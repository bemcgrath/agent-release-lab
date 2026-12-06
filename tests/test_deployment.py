"""Offline coverage for current authorization and atomic simulated initiation."""

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier

import pytest
from httpx import ASGITransport, AsyncClient

from agent_release_lab.governance import api
from agent_release_lab.governance.deployment import DeploymentBinding, DeploymentGate, DeploymentRequest, TARGET
from agent_release_lab.governance.models import Activation, LocalTrust, OwnershipAssignment
from agent_release_lab.governance.policy import Policy
from agent_release_lab.governance.service import Governance
from agent_release_lab.identity import canonical_json, sha256
from agent_release_lab.main import create_app
from agent_release_lab.registry import Registry
from agent_release_lab.synthetic_cases import AGENT, NOW, add_evidence, approval, policy_yaml, setup, token, trust


def with_deployers():
    config = trust().model_dump()
    for actor, agent in (("deployer", AGENT), ("peer-deployer", AGENT), ("outside", "other-agent")):
        config["actors"].append({"id": actor, "token_digest": sha256(token(actor).encode()),
                                 "grants": {"deployer": [agent]}})
    return LocalTrust.model_validate(config)


@pytest.fixture
def release(tmp_path):
    clock = [NOW]
    governance, request, _, suites = setup(tmp_path, {"change": "prompt", "fresh": True, "age_days": 6})
    service = Governance(governance.registry, with_deployers(), lambda: clock[0])
    service.activate_trust()
    assessment = service.assess("submitter", request)
    binding = DeploymentRequest(assessment_id=assessment["assessment_id"],
                                candidate_fingerprint=request.candidate_fingerprint, target=TARGET)
    return service, request, binding, suites, clock


def approve(service, binding):
    assert service.decide("release", binding.assessment_id, approval("release"))["authorization"] == "approved"


def test_issue_consume_scope_target_and_audit(release):
    service, _, binding, _, _ = release
    gate = DeploymentGate(service)
    assert gate.issue("deployer", AGENT, binding)["reason"] == "historical_approval_required"
    approve(service, binding)
    for actor in ("release", "owner", "outside"):
        assert gate.issue(actor, AGENT, binding)["reason"] == "deployer_scope_required"
    wrong = DeploymentRequest.model_validate(binding.model_dump() | {"target": "another-target"})
    assert gate.issue("deployer", AGENT, wrong)["reason"] == "unknown_target"
    grant = gate.issue("deployer", AGENT, binding)
    assert grant["status"] == "granted"
    body = DeploymentBinding(candidate_fingerprint=binding.candidate_fingerprint, target=binding.target)
    wrong_candidate = DeploymentBinding(candidate_fingerprint="f" * 64, target=TARGET)
    assert gate.consume("deployer", AGENT, grant["grant_id"], wrong_candidate)["reason"] == "grant_binding_mismatch"
    assert gate.consume("peer-deployer", AGENT, grant["grant_id"], body)["reason"] == "grant_binding_mismatch"
    assert gate.consume("deployer", AGENT, grant["grant_id"], body)["status"] == "initiated"
    assert gate.consume("deployer", AGENT, grant["grant_id"], body)["reason"] == "grant_already_consumed"
    events = [event for event in service.audit("release", AGENT) if event["event"].startswith("deployment_")]
    assert [event["event"] for event in events].count("deployment_denied") == 8
    consumed, replay = events[-2:]
    # Failed binding attempts appear between issuance and consumption.
    issued = next(event for event in events if event["event"] == "deployment_grant_issued")
    assert issued["details"]["expires_at"] == grant["expires_at"]
    assert consumed["event"] == "deployment_grant_consumed"
    assert replay["details"]["reason"] == "grant_already_consumed"
    for event in (issued, consumed):
        details = event["details"]
        assert event["actor"] == "deployer"
        assert details["grant_id"] == grant["grant_id"]
        assert details["assessment_id"] == binding.assessment_id
        assert details["approvals"] == [{"actor": "release", "role": "release", "decision": "approve"}]
        assert details["reassessment"]["evidence"]


@pytest.mark.parametrize("change, reason", [
    ("owner", "fresh_assessment_required"), ("policy", "fresh_assessment_required"),
    ("trust", "approver_scope_changed"), ("evidence", "current_gate_blocked"),
    ("expiration", "grant_expired"),
])
def test_consumption_rechecks_state_and_never_initiates_on_denial(release, change, reason):
    service, request, binding, suites, clock = release
    approve(service, binding)
    gate = DeploymentGate(service)
    grant = gate.issue("deployer", AGENT, binding)
    assert grant["status"] == "granted"
    if change == "owner":
        service.assign_owner("admin", AGENT, OwnershipAssignment(owner_id="next-owner", rationale="Synthetic handoff"))
    elif change == "policy":
        policy = Policy.from_yaml(policy_yaml(suites, ["S1"], "r2"))
        active = service.active("admin", AGENT)
        service.activate("admin", AGENT, Activation(
            policy_fingerprint=service.register_policy("admin", policy),
            baseline_fingerprint=active["baseline_fingerprint"],
        ))
    elif change == "trust":
        configuration = with_deployers().model_dump()
        next(actor for actor in configuration["actors"] if actor["id"] == "release")["grants"] = {}
        replacement = Governance(service.registry, LocalTrust.model_validate(configuration), service.clock)
        replacement.activate_trust()
        assert gate.consume("deployer", AGENT, grant["grant_id"], binding)["reason"] == "server_trust_stale"
        gate = DeploymentGate(replacement)
    elif change == "evidence":
        candidate = service.registry.get_manifest(request.candidate_fingerprint)
        add_evidence(service.registry, candidate, suites["S1"], "regression", {"result": "failed"},
                     evidence_id="omitted-failure")
    else:
        clock[0] += timedelta(minutes=5)
    assert gate.consume("deployer", AGENT, grant["grant_id"], binding)["reason"] == reason
    with service.registry.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM simulated_deployments").fetchone()[0] == 0


def test_stale_evidence_denies_issuance(release):
    service, _, binding, _, clock = release
    approve(service, binding)
    clock[0] += timedelta(days=2)
    assert DeploymentGate(service).issue("deployer", AGENT, binding)["reason"] == "current_gate_blocked"
    denial = service.audit("release", AGENT)[-1]
    assert "evidence_stale" in {reason["code"] for reason in denial["details"]["reassessment"]["reasons"]}


def test_concurrent_consumption_only_initiates_once(release):
    service, _, binding, _, _ = release
    approve(service, binding)
    first = DeploymentGate(service)
    second = DeploymentGate(Governance(Registry(service.registry.path), service.trust, service.clock))
    grant = first.issue("deployer", AGENT, binding)
    barrier = Barrier(2)

    def consume(gate):
        barrier.wait(timeout=10)
        return gate.consume("deployer", AGENT, grant["grant_id"], binding)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(consume, (first, second)))
    assert sorted(result["status"] for result in results) == ["denied", "initiated"]
    assert [result["reason"] for result in results if result["status"] == "denied"] == ["grant_already_consumed"]
    with service.registry.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM simulated_deployments").fetchone()[0] == 1


def test_deployment_api(release, monkeypatch):
    service, _, binding, _, _ = release
    approve(service, binding)
    monkeypatch.setattr(api, "Governance", lambda registry, trust: Governance(registry, trust, service.clock))
    path = f"/v1/governance/agents/{AGENT}/deployment-grants"
    body = binding.model_dump()
    headers = {"Authorization": "Bearer " + token("deployer")}
    async def exercise():
        app = create_app(service.registry.path, trust=service.trust)
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            assert (await client.post(path, json=body)).status_code == 401
            assert (await client.post(path, json=body, headers={
                "Authorization": "Bearer " + token("release"),
            })).status_code == 403
            assert (await client.post(path, content='{"target":"a","target":"b"}', headers=headers | {
                "Content-Type": "application/json",
            })).status_code == 422
            issued = await client.post(path, json=body, headers=headers)
            assert issued.status_code == 201
            consume = f"{path}/{issued.json()['grant_id']}/consume"
            body.pop("assessment_id")
            assert (await client.post(consume, json=body, headers=headers)).status_code == 201
            replay = await client.post(consume, json=body, headers=headers)
            assert replay.status_code == 409 and replay.json()["reason"] == "grant_already_consumed"

    asyncio.run(exercise())


def test_audit_failure_rolls_back_simulated_initiation(release, monkeypatch):
    service, _, binding, _, _ = release
    approve(service, binding)
    gate = DeploymentGate(service)
    grant = gate.issue("deployer", AGENT, binding)

    def fail_audit(*args):
        raise RuntimeError("Synthetic audit write failure")

    with monkeypatch.context() as patch:
        patch.setattr(service, "_audit", fail_audit)
        with pytest.raises(RuntimeError, match="audit write failure"):
            gate.consume("deployer", AGENT, grant["grant_id"], binding)
    with service.registry.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM simulated_deployments").fetchone()[0] == 0
    assert gate.consume("deployer", AGENT, grant["grant_id"], binding)["status"] == "initiated"


def test_approver_with_deployer_role_cannot_issue_or_consume(release):
    service, request, _, _, clock = release
    config = service.trust.model_dump()
    next(actor for actor in config["actors"] if actor["id"] == "release")["grants"]["deployer"] = [AGENT]
    service = Governance(service.registry, LocalTrust.model_validate(config), service.clock)
    service.activate_trust()
    assessment = service.assess("submitter", request)
    binding = DeploymentRequest(assessment_id=assessment["assessment_id"],
                                candidate_fingerprint=request.candidate_fingerprint, target=TARGET)
    approve(service, binding)
    gate = DeploymentGate(service)
    assert gate.issue("release", AGENT, binding)["reason"] == "approver_cannot_deploy"

    # Represent a grant issued before separation was enforced.
    grant_id = "legacy-synthetic-grant"
    with service.registry.transaction(write=True) as db:
        db.execute("INSERT INTO deployment_grants VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            grant_id, AGENT, "release", binding.assessment_id, binding.candidate_fingerprint, TARGET,
            clock[0].isoformat(), (clock[0] + timedelta(minutes=5)).isoformat(),
        ))
    assert gate.consume("release", AGENT, grant_id, binding)["reason"] == "approver_cannot_deploy"
    with service.registry.transaction() as db:
        assert db.execute("SELECT COUNT(*) FROM simulated_deployments").fetchone()[0] == 0
    assert gate.issue("deployer", AGENT, binding)["status"] == "granted"


def test_consumption_reports_the_grants_assessment_id(release):
    service, _, binding, _, _ = release
    approve(service, binding)
    gate = DeploymentGate(service)
    grant = gate.issue("deployer", AGENT, binding)
    supplied = DeploymentRequest.model_validate(binding.model_dump() | {"assessment_id": "other-assessment"})
    result = gate.consume("deployer", AGENT, grant["grant_id"], supplied)
    assert result["status"] == "initiated"
    assert result["assessment_id"] == grant["assessment_id"] == binding.assessment_id
    assert service.audit("release", AGENT)[-1]["details"]["assessment_id"] == binding.assessment_id


def test_deployment_accepts_pre_phase_3_assessment_without_comparison_or_control_details(release):
    service, _, binding, _, _ = release
    approve(service, binding)
    with service.registry.transaction(write=True) as db:
        stored = json.loads(db.execute(
            "SELECT decision FROM governance_assessments WHERE id = ?", (binding.assessment_id,)
        ).fetchone()[0])
        for optional_key in ("comparison", "control_details"):
            stored.pop(optional_key, None)
        db.execute(
            "UPDATE governance_assessments SET decision = ? WHERE id = ?",
            (canonical_json(stored), binding.assessment_id),
        )
    gate = DeploymentGate(service)
    grant = gate.issue("deployer", AGENT, binding)
    assert grant["status"] == "granted"
    assert gate.consume("deployer", AGENT, grant["grant_id"], binding)["status"] == "initiated"

    service.assign_owner("admin", AGENT, OwnershipAssignment(owner_id="next-owner", rationale="Synthetic handoff"))
    assert gate.issue("deployer", AGENT, binding) == {
        "status": "denied", "reason": "fresh_assessment_required",
    }
