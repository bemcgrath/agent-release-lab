"""Execute the documented synthetic cases and exercise approval integrity."""

import asyncio
import hmac
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml
from httpx import ASGITransport, AsyncClient

from agent_release_lab.evidence import Evidence
from agent_release_lab.governance.models import (
    Activation, AssessmentRequest, Bootstrap, EvidenceReport, LocalTrust,
    OwnershipAssignment, RuntimeStatement, evidence_signature_payload, rerun_signature_payload,
    runtime_signature_payload,
)
from agent_release_lab.governance.policy import Policy
from agent_release_lab.governance.service import Governance, GovernanceInputError, Unauthorized
from agent_release_lab.identity import canonical_json, sha256
from agent_release_lab.main import create_app
from agent_release_lab.registry import RecordConflict, Registry
from agent_release_lab.synthetic_cases import (
    AGENT, EVIDENCE_KEY, NOW, add_evidence, approval, manifest, policy_yaml, runtime, setup, sign_runtime, suite, token, trust,
)


CASES = json.loads(
    (Path(__file__).resolve().parents[1] / "fixtures/governance/scenarios.json").read_text(encoding="utf-8")
)["cases"]


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_documented_synthetic_scenario(tmp_path, case):
    service, request, _, _ = setup(tmp_path, case)
    result = service.assess("submitter", request)
    assert result["eligibility"] == case["eligibility"], result
    if "tier" in case:
        assert result["risk_tier"] == case["tier"]
    if "reason" in case:
        assert case["reason"] in {reason["code"] for reason in result["reasons"]}
    if "missing" in case:
        assert {"code": "evidence_missing", "control": case["missing"]} in result["reasons"]
    if "single_approval" in case:
        result = service.decide("release", result["assessment_id"], approval("release"))
        assert result["eligibility"] == "eligible"
        assert result["authorization"] == case["single_approval"]
    if case["id"] == "02":
        assert result["change_categories"] == ["administrative", "governance"]
    if case["id"] == "18":
        assert {"behavioral", "permission", "security"} <= set(result["change_categories"])
        assert {"regression", "least-privilege", "rollback", "isolation"} == set(result["mandatory_controls"])


def test_strict_yaml_and_immutable_policy(tmp_path):
    service, _, policy, suites = setup(tmp_path, {})
    text = policy_yaml(suites, ["S1"])
    for invalid in (
        text + "\nschema_version: 1\n", text.replace("schema_version: 1", "schema_version: true"),
        text.replace("schema_version: 1", "schema_version: 01"), text + "\nextra: true\n",
        text.replace("schema_version: 1", "schema_version: !!int 1"),
        text.replace("schema_version: 1", "schema_version: &version 1") + "\nextra: *version\n",
        text.replace("    read: low", "    read: low\n    read: high"),
        "[" * 1500 + "0" + "]" * 1500,
        ":\n  - [",
    ):
        with pytest.raises(ValueError):
            Policy.from_yaml(invalid)
    assert service.register_policy("admin", Policy.from_yaml(text)) == policy.fingerprint
    conflict = Policy.from_yaml(text.replace("runtime_max_age_seconds: 604800", "runtime_max_age_seconds: 600"))
    with pytest.raises(RecordConflict):
        service.register_policy("admin", conflict)
    with pytest.raises(ValueError, match="risk floors"):
        Policy.from_yaml(text.replace("    external: high", "    external: low"))


def test_signatures_and_enforced_scope_are_independent(tmp_path):
    service, request, _, _ = setup(tmp_path, {})
    wrong_signature = request.model_dump()
    wrong_signature["evidence"][0]["signature"] = "0" * 64
    result = service.assess("submitter", AssessmentRequest.model_validate(wrong_signature))
    assert result["eligibility"] == "blocked"
    assert {reason["code"] for reason in result["reasons"]} == {"evidence_producer_untrusted"}

    mismatch = request.model_dump()
    statement = mismatch["runtime"]["statement"]
    statement["enforced_boundaries"]["allowed_tools"] = []
    mismatch["runtime"] = sign_runtime(RuntimeStatement.model_validate(statement))
    result = service.assess("submitter", AssessmentRequest.model_validate(mismatch))
    assert result["eligibility"] == "blocked"
    assert result["reasons"] == [{"code": "runtime_boundaries_unverified"}]
    statement["profile"]["impact"] = "unknown"
    with pytest.raises(ValueError):
        AssessmentRequest.model_validate(mismatch | {"runtime": {
            "statement": statement, "signature": "0" * 64,
        }})


def test_scoped_separation_of_duties_and_audit(tmp_path):
    service, request, _, _ = setup(tmp_path, CASES[19])
    assessment = service.assess("submitter", request)
    identifier = assessment["assessment_id"]
    assert assessment["eligibility"] == "eligible"
    assert assessment["authorization"] == "pending"
    with pytest.raises(Unauthorized):
        service.decide("unscoped", identifier, approval("release"))
    with pytest.raises(Unauthorized):
        service.decide("submitter", identifier, approval("release"))
    assert service.decide("release", identifier, approval("release"))["authorization"] == "pending"
    with pytest.raises(Unauthorized):
        service.decide("release", identifier, approval("security"))
    result = service.decide("security", identifier, approval("security"))
    assert result["authorization"] == "approved"
    assert result["deployment_authorization"] == "not_evaluated"
    audit = service.audit("admin", AGENT)
    assert [event["event"] for event in audit][-3:] == [
        "assessment_recorded", "human_decision_recorded", "human_decision_recorded",
    ]
    final = audit[-1]
    assert final["actor"] == "security"
    assert final["details"]["authorization"] == "approved"
    assert final["details"]["role"] == "security"
    assert final["details"]["reassessment"]["policy_fingerprint"] == assessment["policy_fingerprint"]
    assert final["details"]["reassessment"]["evidence"] == assessment["evidence"]
    assert service.audit("security", AGENT, after_id=final["id"]) == []


@pytest.mark.parametrize("trigger", ["policy", "policy_rollback", "expiry", "artifact", "metadata"])
def test_approval_reassesses_current_inputs(tmp_path, trigger):
    current = [NOW]
    service, request, _, suites = setup(tmp_path, {}, clock=lambda: current[0])
    assessment = service.assess("submitter", request)
    if trigger in {"policy", "policy_rollback"}:
        previous = service.active("admin", AGENT)
        updated = Policy.from_yaml(policy_yaml(suites, ["S1"], revision="r2"))
        fingerprint = service.register_policy("admin", updated)
        service.activate("admin", AGENT, Activation(
            baseline_fingerprint=previous["baseline_fingerprint"], policy_fingerprint=fingerprint,
        ))
        if trigger == "policy_rollback":
            service.activate("admin", AGENT, Activation(
                baseline_fingerprint=previous["baseline_fingerprint"],
                policy_fingerprint=previous["policy_fingerprint"],
            ))
    elif trigger == "expiry":
        current[0] += timedelta(days=8)
    elif trigger == "artifact":
        with sqlite3.connect(service.registry.path) as db:
            db.execute("UPDATE evidence SET artifact = ?", (b"tampered after assessment",))
    else:
        with sqlite3.connect(service.registry.path) as db:
            payload = json.loads(db.execute("SELECT payload FROM evidence").fetchone()[0])
            payload["source"] = "Changed provenance"
            db.execute("UPDATE evidence SET payload = ?", (canonical_json(payload),))
    identifier = assessment["assessment_id"]
    rejected = service.decide("release", identifier, approval("release"))
    assert rejected["authorization"] == "stale"
    assert service.get_assessment("release", identifier)["authorization"] == "stale"
    assert not rejected["approvals"]
    assert service.audit("admin", AGENT)[-1]["event"] == "approval_rejected_stale"
    with pytest.raises(RecordConflict):
        service.decide("release", identifier, approval("release"))


def test_concurrent_approval_serializes_and_cannot_duplicate_role(tmp_path):
    service, request, _, _ = setup(tmp_path, CASES[19])
    identifier = service.assess("submitter", request)["assessment_id"]

    def attempt():
        try:
            return service.decide("release", identifier, approval("release"))["authorization"]
        except Unauthorized:
            return "rejected"

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(lambda _: attempt(), range(2))) == ["pending", "rejected"]
    assert service.decide("security", identifier, approval("security"))["authorization"] == "approved"
    assert len(service.get_assessment("release", identifier)["approvals"]) == 2


def test_decline_is_a_terminal_human_decision(tmp_path):
    service, request, _, _ = setup(tmp_path, {})
    identifier = service.assess("submitter", request)["assessment_id"]
    assert service.decide("release", identifier, approval("release", "decline"))["authorization"] == "declined"
    with pytest.raises(RecordConflict):
        service.decide("release", identifier, approval("release"))


def test_omitted_failed_evidence_blocks_until_authenticated_remediation(tmp_path):
    service, request, _, suites = setup(tmp_path, {})
    candidate = service.registry.get_manifest(request.candidate_fingerprint)
    failed = add_evidence(service.registry, candidate, suites["S1"], "regression",
                          {"result": "failed", "age_days": 1}, evidence_id="omitted-failure")
    blocked = service.assess("submitter", request)
    assert blocked["eligibility"] == "blocked"
    assert any(reason["code"] == "evidence_proof_missing" and reason["evidence_id"] == "omitted-failure"
               for reason in blocked["reasons"])
    service.report_evidence(EvidenceReport.model_validate(failed))
    blocked = service.assess("submitter", request)
    assert blocked["eligibility"] == "blocked"
    assert any(reason["code"] == "evidence_failed" and reason["evidence_id"] == "omitted-failure"
               for reason in blocked["reasons"])

    replacement = add_evidence(service.registry, candidate, suites["S1"], "regression", {}, evidence_id="remediation")
    predecessor = {key: val for key, val in failed.items() if key != "signature"}
    forged = EvidenceReport.model_validate(replacement | {"supersedes": predecessor})
    with pytest.raises(Unauthorized):
        service.report_evidence(forged)
    assert service.assess("submitter", request)["eligibility"] == "blocked"

    rerun, _ = service.registry.get_evidence(replacement["evidence_id"])
    signed = hmac.digest(EVIDENCE_KEY, rerun_signature_payload(rerun, forged.supersedes), "sha256").hex()
    service.report_evidence(EvidenceReport.model_validate(
        replacement | {"supersedes": predecessor, "signature": signed}
    ))
    eligible = service.assess("submitter", request)
    assert eligible["eligibility"] == "eligible"
    assert any(reason["code"] == "evidence_superseded" and reason["evidence_id"] == "omitted-failure"
               and reason["superseded_by"] == "remediation" for reason in eligible["reasons"])
    assert {"synthetic-regression", "omitted-failure", "remediation"} == {
        ref["evidence_id"] for ref in eligible["evidence"]
    }


def test_failure_registered_after_assessment_invalidates_approval(tmp_path):
    service, request, _, suites = setup(tmp_path, {})
    assessment = service.assess("submitter", request)
    candidate = service.registry.get_manifest(request.candidate_fingerprint)
    proof = add_evidence(service.registry, candidate, suites["S1"], "regression",
                         {"result": "failed"}, evidence_id="late-failure")
    service.report_evidence(EvidenceReport.model_validate(proof))
    rejected = service.decide("release", assessment["assessment_id"], approval("release"))
    assert rejected["authorization"] == "stale"
    assert {"evidence_failed", "control_passed"} == {
        reason["code"] for reason in rejected["reassessment"]["reasons"]
    }


def test_signed_rerun_cannot_supersede_a_different_check(tmp_path):
    service, request, _, suites = setup(tmp_path, {})
    candidate = service.registry.get_manifest(request.candidate_fingerprint)
    previous = add_evidence(service.registry, candidate, suites["S1"], "regression",
                            {"result": "failed", "age_days": 1}, evidence_id="failure")
    successor = add_evidence(service.registry, candidate, suites["S1"], "least-privilege", {},
                             evidence_id="other-check")
    predecessor = {key: val for key, val in previous.items() if key != "signature"}
    report = EvidenceReport.model_validate(successor | {"supersedes": predecessor})
    record, _ = service.registry.get_evidence(report.evidence_id)
    signed = hmac.digest(EVIDENCE_KEY, rerun_signature_payload(record, report.supersedes), "sha256").hex()
    with pytest.raises(GovernanceInputError, match="predecessor"):
        service.report_evidence(EvidenceReport.model_validate(
            report.model_dump() | {"signature": signed},
        ))


def test_unapproved_baseline_and_bootstrap_bypass_are_rejected(tmp_path):
    registry = Registry(tmp_path / "baseline.sqlite3")
    service = Governance(registry, trust(), lambda: NOW)
    service.activate_trust()
    baseline = manifest()
    arbitrary = manifest("model")
    for candidate in (baseline, arbitrary):
        registry.register_manifest(candidate)
    initial_suite = suite("S1")
    registry.register_suite(initial_suite)
    policy = service.register_policy("admin", Policy.from_yaml(policy_yaml({"S1": initial_suite}, ["S1"])))
    baseline_activation = Activation(baseline_fingerprint=baseline.fingerprint, policy_fingerprint=policy)
    arbitrary_activation = Activation(baseline_fingerprint=arbitrary.fingerprint, policy_fingerprint=policy)
    with pytest.raises(RecordConflict, match="owner"):
        service.activate("admin", AGENT, baseline_activation)
    service.assign_owner("admin", AGENT, OwnershipAssignment(owner_id="owner", rationale="Synthetic owner"))
    with pytest.raises(RecordConflict, match="prior release authorization"):
        service.activate("admin", AGENT, baseline_activation)
    bootstrap = Bootstrap(candidate_fingerprint=baseline.fingerprint, rationale="Initialize first release")
    with pytest.raises(Unauthorized):
        service.bootstrap("release", AGENT, bootstrap)
    receipt = service.bootstrap("admin", AGENT, bootstrap)
    assert receipt["owner_id"] == "owner"
    assert receipt["audit_id"] == [
        item for item in service.audit("admin", AGENT) if item["event"] == "baseline_bootstrapped"
    ][0]["id"]
    with pytest.raises(RecordConflict, match="prior release authorization"):
        service.activate("admin", AGENT, arbitrary_activation)
    service.activate("admin", AGENT, baseline_activation)
    blocked = service.assess("submitter", AssessmentRequest(candidate_fingerprint=arbitrary.fingerprint))
    assert blocked["reasons"] == [{"code": "baseline_not_authorized"}]

    proof = add_evidence(registry, baseline, initial_suite, "regression", {})
    first = service.assess("submitter", AssessmentRequest.model_validate({
        "candidate_fingerprint": baseline.fingerprint, "runtime": runtime(baseline), "evidence": [proof],
    }))
    assert first["authorization"] == "pending"
    with pytest.raises(RecordConflict):
        service.activate("admin", AGENT, arbitrary_activation)
    service.decide("release", first["assessment_id"], approval("release"))
    with pytest.raises(RecordConflict, match="Bootstrap is closed"):
        service.bootstrap("admin", AGENT, Bootstrap(
            candidate_fingerprint=arbitrary.fingerprint, rationale="Attempt bootstrap reuse",
        ))
    with pytest.raises(RecordConflict, match="prior release authorization"):
        service.activate("admin", AGENT, arbitrary_activation)
    second = service.assess("submitter", AssessmentRequest.model_validate({
        "candidate_fingerprint": baseline.fingerprint, "runtime": runtime(baseline), "evidence": [proof],
    }))
    assert second["baseline_authority"] == {
        "kind": "authorized_release", "assessment_id": first["assessment_id"],
        "approving_policy_fingerprint": first["policy_fingerprint"],
    }


def test_owner_changes_are_audited_and_do_not_grant_approval(tmp_path):
    service, request, _, _ = setup(tmp_path, {})
    assessment = service.assess("submitter", request)
    assert assessment["ownership"] == {"owner_id": "owner", "owner_revision": 1}
    assignment = OwnershipAssignment(owner_id="next-owner", rationale="Handover")
    with pytest.raises(Unauthorized):
        service.assign_owner("release", AGENT, assignment)
    service.assign_owner("admin", AGENT, assignment)
    assert Governance(service.registry, trust(), lambda: NOW).owner("admin", AGENT) == {
        "owner_id": "next-owner", "owner_revision": 2,
    }
    event = service.audit("admin", AGENT)[-1]
    assert event["actor"] == "admin"
    assert event["event"] == "agent_owner_assigned"
    assert event["details"]["previous_owner"]["owner_id"] == "owner"
    with pytest.raises(Unauthorized):
        service.decide("next-owner", assessment["assessment_id"], approval("release"))
    assert service.decide("release", assessment["assessment_id"], approval("release"))["authorization"] == "stale"


@pytest.mark.parametrize("restore_original", [False, True])
def test_trust_changes_invalidate_pending_and_audit_revision(tmp_path, restore_original):
    service, request, _, _ = setup(tmp_path, {})
    assessment = service.assess("submitter", request)
    old_fingerprint = assessment["trust_fingerprint"]
    changed = trust().model_dump()
    for actor in changed["actors"]:
        if actor["id"] == "release":
            actor["token_digest"] = sha256(b"synthetic replacement token")
    revised = Governance(service.registry, LocalTrust.model_validate(changed), lambda: NOW)
    revised.activate_trust()
    assert revised.trust_fingerprint != old_fingerprint
    reviewer = Governance(service.registry, trust(), lambda: NOW) if restore_original else revised
    reviewer.activate_trust()
    assert reviewer.get_assessment("release", assessment["assessment_id"])["authorization"] == "stale"
    result = reviewer.decide("release", assessment["assessment_id"], approval("release"))
    assert result["authorization"] == "stale"
    assert result["reassessment"]["trust_generation"] > assessment["trust_generation"]
    assert result["reassessment"]["trust_fingerprint"] == reviewer.trust_fingerprint
    event = reviewer.audit("admin", AGENT)[-1]
    assert event["details"]["original_trust_fingerprint"] == old_fingerprint
    assert event["details"]["trust_fingerprint"] == reviewer.trust_fingerprint
    assert EVIDENCE_KEY.hex() not in json.dumps(reviewer.audit("admin", AGENT))
    refreshed = reviewer.assess("submitter", request)
    assert reviewer.decide("release", refreshed["assessment_id"], approval("release"))["authorization"] == "approved"
    assert reviewer.audit("admin", AGENT)[-1]["details"]["trust_fingerprint"] == reviewer.trust_fingerprint


def test_switching_approved_baseline_and_policy_cannot_skip_governance_controls(tmp_path):
    service, _, policy, suites = setup(tmp_path, {})
    candidate = manifest("rules")
    service.registry.register_manifest(candidate)
    proof = add_evidence(service.registry, candidate, suites["S1"], "regression", {}, evidence_id="approved-release")
    request = AssessmentRequest.model_validate({
        "candidate_fingerprint": candidate.fingerprint, "runtime": runtime(candidate), "evidence": [proof],
    })
    approved = service.assess("submitter", request)
    assert service.decide("release", approved["assessment_id"], approval("release"))["authorization"] == "approved"
    updated = yaml.safe_load(policy_yaml(suites, ["S1"], revision="r2"))
    updated["change_controls"]["governance"] = ["isolation"]
    fingerprint = service.register_policy("admin", Policy.from_yaml(yaml.safe_dump(updated)))
    active = service.activate("admin", AGENT, Activation(
        baseline_fingerprint=candidate.fingerprint, policy_fingerprint=fingerprint,
    ))
    assert active["baseline_policy_fingerprint"] == policy.fingerprint
    result = service.assess("submitter", request)
    assert result["baseline_authority"]["approving_policy_fingerprint"] == approved["policy_fingerprint"]
    assert result["change_categories"] == ["governance"]
    assert result["eligibility"] == "blocked"
    assert {"code": "evidence_missing", "control": "isolation"} in result["reasons"]

    # Read the approving assessment even if an earlier build persisted the wrong pin.
    with sqlite3.connect(service.registry.path) as db:
        db.execute("UPDATE governance_active SET baseline_policy_fingerprint = ?", (fingerprint,))
    assert service.assess("submitter", request)["eligibility"] == "blocked"


def test_stale_servers_cannot_restore_trust_or_mutate_current_assessment(tmp_path):
    service, request, _, _ = setup(tmp_path, {})
    idle_app = create_app(service.registry.path, trust=trust())
    cached_app = create_app(service.registry.path, trust=trust())

    async def get(client_app, bearer):
        async with AsyncClient(transport=ASGITransport(app=client_app), base_url="http://test") as client:
            return await client.get(
                f"/v1/governance/agents/{AGENT}/active-policy", headers={"Authorization": f"Bearer {bearer}"},
            )

    assert asyncio.run(get(cached_app, token("release"))).status_code == 200
    changed = trust().model_dump()
    fresh_token = "synthetic-replacement-token"
    next(actor for actor in changed["actors"] if actor["id"] == "release")["token_digest"] = sha256(fresh_token.encode())
    rotated_trust = LocalTrust.model_validate(changed)
    rotated = Governance(service.registry, rotated_trust, lambda: NOW)
    activated = rotated.activate_trust()
    fresh = rotated.assess("submitter", request)
    assert asyncio.run(get(idle_app, "invalid-token")).status_code == 401
    assert asyncio.run(get(idle_app, token("release"))).status_code == 409
    assert asyncio.run(get(cached_app, token("release"))).status_code == 409
    with pytest.raises(RecordConflict, match="trust configuration is stale"):
        service.decide("release", fresh["assessment_id"], approval("release"))
    assert rotated.get_assessment("release", fresh["assessment_id"])["authorization"] == "pending"
    assert rotated.activate_trust() == activated
    current_app = create_app(service.registry.path, trust=rotated_trust)
    assert asyncio.run(get(current_app, token("release"))).status_code == 401
    assert asyncio.run(get(current_app, fresh_token)).status_code == 200
    assert rotated.decide("release", fresh["assessment_id"], approval("release"))["authorization"] == "approved"


def test_governance_rest_flow(tmp_path):
    service, request, _, suites = setup(tmp_path, {}, clock=lambda: datetime(2026, 1, 20, tzinfo=timezone.utc))
    # Use the server's clock by signing a fresh attestation and registering fresh evidence.
    now = datetime.now(timezone.utc)
    candidate = service.registry.get_manifest(request.candidate_fingerprint)
    fresh = request.model_dump(mode="json")
    fresh["runtime"]["statement"]["verified_at"] = now.isoformat()
    fresh["runtime"] = sign_runtime(RuntimeStatement.model_validate(fresh["runtime"]["statement"]))
    old_evidence, artifact = service.registry.get_evidence("synthetic-regression")
    new_evidence = Evidence.from_json(canonical_json(old_evidence.model_dump(mode="json") | {
        "id": "http-fresh", "executed_at": now.isoformat(),
    }))
    fingerprint = service.registry.register_evidence(new_evidence, artifact)
    fresh["evidence"] = [{
        "evidence_id": new_evidence.id, "record_fingerprint": fingerprint,
        "signature": hmac.digest(EVIDENCE_KEY, evidence_signature_payload(new_evidence), "sha256").hex(),
    }]
    predecessor = {"evidence_id": old_evidence.id, "record_fingerprint": old_evidence.fingerprint}
    rerun = EvidenceReport.model_validate(fresh["evidence"][0] | {"supersedes": predecessor})
    signed_report = rerun.model_dump() | {
        "signature": hmac.digest(EVIDENCE_KEY, rerun_signature_payload(new_evidence, rerun.supersedes), "sha256").hex(),
    }

    async def exercise():
        app = create_app(service.registry.path, trust=trust())
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            root = "/v1/governance"
            admin = {"Authorization": f"Bearer {token('admin')}", "Content-Type": "application/yaml"}
            submitter = {"Authorization": f"Bearer {token('submitter')}"}
            approver = {"Authorization": f"Bearer {token('release')}"}
            raw = policy_yaml(suites, ["S1"], revision="http-r1")
            denied = await client.post(f"{root}/policies", content=raw, headers={"Content-Type": "application/yaml"})
            assert denied.status_code == 401
            invalid = await client.post(f"{root}/policies", content=raw + "\nschema_version: 1", headers=admin)
            assert invalid.status_code == 422
            created = await client.post(f"{root}/policies", content=raw, headers=admin)
            assert created.status_code == 200, created.text
            policy = created.json()["fingerprint"]
            detail = await client.get(f"{root}/policies/{policy}", headers=submitter)
            assert detail.json()["record"]["revision"] == "http-r1"
            agent_path = f"{root}/agents/{AGENT}"
            activation = {"baseline_fingerprint": candidate.fingerprint, "policy_fingerprint": policy}
            assert (await client.put(f"{agent_path}/active-policy", json=activation, headers=submitter)).status_code == 403
            assert (await client.put(f"{agent_path}/active-policy", json=activation,
                                     headers={"Authorization": f"Bearer {token('admin')}"})).status_code == 200
            assert (await client.get(f"{agent_path}/active-policy", headers=submitter)).json()["policy_fingerprint"] == policy
            assert (await client.get(f"{agent_path}/owner", headers=submitter)).json()["owner_id"] == "owner"
            assert (await client.put(f"{agent_path}/owner", headers=submitter, json={
                "owner_id": "next-owner", "rationale": "Unauthorized reassignment",
            })).status_code == 403
            assert (await client.post(f"{agent_path}/bootstrap", headers={"Authorization": f"Bearer {token('admin')}"},
                                      json={"candidate_fingerprint": candidate.fingerprint,
                                            "rationale": "Attempt to reopen bootstrap"})).status_code == 409
            report = await client.post(f"{root}/evidence-reports", json=signed_report)
            assert report.status_code == 200, report.text
            assessed = await client.post(f"{root}/assessments", json=fresh, headers=submitter)
            assert assessed.status_code == 200, assessed.text
            assert assessed.json()["eligibility"] == "eligible", assessed.text
            target = f"{root}/assessments/{assessed.json()['assessment_id']}"
            assert (await client.post(f"{target}/decisions", json=approval("release").model_dump(),
                                      headers=submitter)).status_code == 403
            decided = await client.post(f"{target}/decisions", json=approval("release").model_dump(), headers=approver)
            assert decided.json()["authorization"] == "approved"
            assert (await client.get(target, headers=approver)).json()["authorization"] == "approved"
            events = await client.get(f"{agent_path}/audit", headers=approver)
            assert events.json()["events"][-1]["actor"] == "release"

    asyncio.run(exercise())
