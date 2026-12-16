"""Synthetic credentials and signers exercise the protected local profile."""

import asyncio
import hmac
import json
from concurrent.futures import ThreadPoolExecutor
from base64 import b64encode
from datetime import timedelta, timezone

import pytest
from httpx import ASGITransport, AsyncClient

from agent_release_lab.evidence import Evidence
from agent_release_lab.governance import api, trust as trust_cli
from agent_release_lab.governance.deployment import DeploymentBinding, DeploymentGate, DeploymentRequest, TARGET
from agent_release_lab.governance.models import (
    Activation, EvidenceReference, EvidenceReport, LocalTrust, evidence_signature_payload,
    rerun_signature_payload, runtime_signature_payload, signature_matches,
)
from agent_release_lab.governance.policy import Policy
from agent_release_lab.governance.service import Governance, Unauthorized
from agent_release_lab.governance.trust import archive_trust
from agent_release_lab.identity import canonical_json, sha256
from agent_release_lab.main import create_app
from agent_release_lab.registry import RecordConflict, RecordMissing
from agent_release_lab.reviewers.contracts import ProviderReply, ReviewerConfig, Usage
from agent_release_lab.reviewers.service import AdvisoryStore
from agent_release_lab.synthetic_cases import AGENT, CHECKS, EVIDENCE_KEY, NOW, approval, manifest, setup, token, trust


def credential(name, days=1):
    return {"token_digest": sha256(token(name).encode()), "expires_at": NOW + timedelta(days=days)}


def config():
    data = trust().model_dump()
    data["shared"] = {"producers": {"runner": [AGENT]}, "verifiers": {"verifier": [AGENT]}}
    for actor in data["actors"]:
        actor.pop("token_digest")
        actor["credentials"] = [credential(actor["id"])]
        if actor["id"] == "release":
            actor["credentials"].append(credential("alternate", 2))
            actor["grants"]["deployer"] = [AGENT]
    data["actors"].append({"id": "deploy", "credentials": [credential("deploy")], "grants": {"deployer": [AGENT]}})
    return data


def start(tmp_path, change="prompt"):
    legacy, request, policy, suites = setup(tmp_path, {"fresh": True, "change": change, "checks": CHECKS})
    clock = [NOW]
    service = Governance(legacy.registry, LocalTrust.model_validate(config()), lambda: clock[0])
    service.activate_trust()
    return service, request, policy, suites, clock


def session(service, name):
    return service.authenticate(token(name))


def assess(service, request):
    return service.assess(session(service, "submitter"), request)


def binding(result):
    return DeploymentRequest(assessment_id=result["assessment_id"],
                             candidate_fingerprint=result["candidate_fingerprint"], target=TARGET)


def test_principal_and_expiration_rechecked_in_transaction(tmp_path):
    service, request, _, _, clock = start(tmp_path, "egress")
    result = assess(service, request)
    assert result["risk_tier"] == "high" and result["eligibility"] == "eligible"
    aid = result["assessment_id"]
    release = session(service, "release")
    alternate = session(service, "alternate")
    assert release == alternate == "release"
    with pytest.raises(Unauthorized):
        service.decide("release", aid, approval("release"))
    with pytest.raises(Unauthorized):
        service.decide(session(service, "unscoped"), aid, approval("release"))
    clock[0] += timedelta(days=1)
    with pytest.raises(Unauthorized):
        session(service, "release")
    with pytest.raises(Unauthorized):
        service.decide(release, aid, approval("release"))
    clock[0] = NOW
    service.decide(release, aid, approval("release"))
    with pytest.raises(Unauthorized):
        service.decide(alternate, aid, approval("security"))
    service.decide(session(service, "security"), aid, approval("security"))
    assert DeploymentGate(service).issue(alternate, AGENT, binding(result))["reason"] == "approver_cannot_deploy"
    events = service.audit(alternate, AGENT)
    decisions = [e for e in events if e["details"].get("assessment_id") == aid
                 and e["event"] == "human_decision_recorded"]
    assert [e["actor"] for e in decisions] == ["release", "security"]
    assert decisions[-1]["details"]["reassessment"]["evidence"]
    assert decisions[-1]["details"]["reassessment"]["policy_fingerprint"] == result["policy_fingerprint"]
    for secret in (token("release"), sha256(token("release").encode()), EVIDENCE_KEY.hex(), "signature"):
        assert secret not in json.dumps(events)


def test_ambiguous_or_unbounded_credentials_rejected():
    for item in (credential("security"), credential("new") | {"expires_at": NOW.replace(tzinfo=None)}):
        data = config()
        data["actors"][0]["credentials"].append(item)
        with pytest.raises(ValueError):
            LocalTrust.model_validate(data)
    data = config()
    data["actors"][0]["token_digest"] = sha256(b"legacy")
    with pytest.raises(ValueError):
        LocalTrust.model_validate(data)


def test_protected_registration_and_stale_legacy_app(tmp_path, monkeypatch):
    service, request, _, suites, clock = start(tmp_path)
    monkeypatch.setattr(api, "Governance", lambda registry, trust: Governance(registry, trust, service.clock))
    record, artifact = service.registry.get_evidence("synthetic-regression")
    new = Evidence.from_json(canonical_json(record.model_dump(mode="json") | {"id": "second-run"}))
    body = {"record": new.model_dump(mode="json"), "artifact_base64": b64encode(artifact).decode()}
    signed = {"X-Producer-Signature": hmac.digest(EVIDENCE_KEY, evidence_signature_payload(new), "sha256").hex()}
    def bearer(name):
        return {"Authorization": "Bearer " + token(name)}

    async def run():
        path = service.registry.path
        legacy = create_app(path, trust=trust())
        async with AsyncClient(transport=ASGITransport(app=legacy), base_url="http://test") as client:
            assert (await client.post("/v1/evidence", json=body)).status_code == 409
        app = create_app(path, trust=service.trust)
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            for endpoint, payload, role in [("/v1/manifests", manifest(), "submitter"),
                                            ("/v1/suites", suites["S1"], "admin")]:
                doc = payload.model_dump(mode="json")
                assert (await client.post(endpoint, json=doc)).status_code == 401
                assert (await client.post(endpoint, json=doc, headers=bearer("release"))).status_code == 403
                assert (await client.post(endpoint, json=doc, headers=bearer(role))).status_code == 200
            for headers in ({}, {"X-Producer-Signature": "0" * 64},
                            {"X-Producer-Signature": request.evidence[0].signature}):
                assert (await client.post("/v1/evidence", json=body, headers=headers)).status_code == 403
            with pytest.raises(RecordMissing):
                service.registry.get_evidence(new.id)
            bad = body | {"artifact_base64": "YWJj"}
            assert (await client.post("/v1/evidence", json=bad, headers=signed)).status_code == 422
            assert (await client.post("/v1/evidence", json=body, headers=signed)).status_code == 200
            assert assess(service, request)["eligibility"] == "blocked"
            report = {"evidence_id": new.id, "record_fingerprint": new.fingerprint,
                      "signature": signed["X-Producer-Signature"]}
            assert (await client.post("/v1/governance/evidence-reports", json=report)).status_code == 200
            assert assess(service, request)["eligibility"] == "eligible"
            clock[0] += timedelta(days=1)
            assert (await client.post("/v1/manifests", json=manifest().model_dump(mode="json"),
                                      headers=bearer("submitter"))).status_code == 401

    asyncio.run(run())
    with pytest.raises(RecordConflict):
        Governance(service.registry, trust()).activate_trust()


@pytest.mark.parametrize("kind,signer,code", [("producers", "runner", "evidence_producer_untrusted"),
                                              ("verifiers", "verifier", "runtime_attestation_untrusted")])
def test_signer_agent_scope_and_emergency_revocation(tmp_path, kind, signer, code):
    service, request, _, _, _ = start(tmp_path)
    pending = assess(service, request)
    approved = assess(service, request)
    service.decide(session(service, "release"), approved["assessment_id"], approval("release"))
    deploy = session(service, "deploy")
    grant = DeploymentGate(service).issue(deploy, AGENT, binding(approved))
    assert grant["status"] == "granted"
    data = config()
    data["shared"][kind][signer] = ["other-agent"]
    current = Governance(service.registry, LocalTrust.model_validate(data), service.clock)
    current.activate_trust()
    assert code in {reason["code"] for reason in assess(current, request)["reasons"]}
    if kind == "producers":
        with pytest.raises(Unauthorized):
            current.report_evidence(EvidenceReport.model_validate(request.evidence[0].model_dump()))
    del data["shared"][kind][signer]
    del data["producer_keys" if kind == "producers" else "runtime_keys"][signer]
    revoked = Governance(service.registry, LocalTrust.model_validate(data), service.clock)
    revoked.activate_trust()
    with pytest.raises(RecordConflict):
        service.authenticate(token("release"))
    assert revoked.decide(session(revoked, "release"), pending["assessment_id"],
                          approval("release"))["authorization"] == "stale"
    body = DeploymentBinding(candidate_fingerprint=request.candidate_fingerprint, target=TARGET)
    stale = DeploymentGate(service).consume(deploy, AGENT, grant["grant_id"], body)
    assert stale == {"status": "denied", "reason": "server_trust_stale"}
    assert DeploymentGate(revoked).consume(session(revoked, "deploy"), AGENT, grant["grant_id"],
                                           body)["reason"] == "current_gate_blocked"


def test_planned_rotation_requires_new_pin_and_proof(tmp_path):
    service, request, policy, _, _ = start(tmp_path)
    assert assess(service, request)["eligibility"] == "eligible"
    replacement = sha256(b"synthetic verifier rollover")
    data = config()
    data["runtime_keys"]["verifier"] = replacement
    rotated = Governance(service.registry, LocalTrust.model_validate(data), service.clock)
    rotated.activate_trust()
    runtime = request.runtime.model_dump()
    runtime["signature"] = hmac.digest(bytes.fromhex(replacement),
                                       runtime_signature_payload(request.runtime.statement), "sha256").hex()
    fresh = type(request).model_validate(request.model_dump() | {"runtime": runtime})
    assert assess(rotated, fresh)["eligibility"] == "blocked"
    updated = Policy.model_validate(policy.model_dump() | {
        "revision": "rotation", "runtime_verifier_keys": {"verifier": sha256(bytes.fromhex(replacement))}})
    admin = session(rotated, "admin")
    pin = rotated.register_policy(admin, updated)
    rotated.activate(admin, AGENT, Activation(policy_fingerprint=pin, baseline_fingerprint=manifest().fingerprint))
    assert assess(rotated, request)["eligibility"] == "blocked"
    assert assess(rotated, fresh)["eligibility"] == "eligible"


def test_producer_rollover_preserves_archive_and_requires_fresh_remediation(tmp_path):
    service, request, policy, _, clock = start(tmp_path)
    archive_trust(tmp_path, service.trust)
    archive_trust(tmp_path, service.trust)
    old = request.evidence[0]
    service.report_evidence(EvidenceReport.model_validate(old.model_dump()))
    original = assess(service, request)
    data = config()
    key = bytes.fromhex(sha256(b"fictional replacement runner"))
    data["producer_keys"]["runner"] = key.hex()
    rotated = Governance(service.registry, LocalTrust.model_validate(data), service.clock)
    rotated.activate_trust()
    admin = session(rotated, "admin")
    updated = Policy.model_validate(policy.model_dump() | {
        "revision": "replacement", "producer_keys": {"runner": sha256(key)}})
    pin = rotated.register_policy(admin, updated)
    rotated.activate(admin, AGENT, Activation(policy_fingerprint=pin, baseline_fingerprint=manifest().fingerprint))
    assert assess(rotated, request)["eligibility"] == "blocked"
    record, artifact = rotated.registry.get_evidence(old.evidence_id)
    archive = tmp_path / (original["trust_fingerprint"] + ".trust-archive")
    historical = LocalTrust.from_json(archive.read_bytes())
    assert historical.fingerprint == original["trust_fingerprint"]
    assert signature_matches(historical.producer_keys["runner"], policy.producer_keys["runner"],
                             evidence_signature_payload(record), old.signature)
    with pytest.raises(Unauthorized):
        rotated.report_evidence(EvidenceReport.model_validate(old.model_dump()))
    clock[0] += timedelta(seconds=1)
    rerun = Evidence.from_json(canonical_json(record.model_dump(mode="json") | {
        "id": "replacement-run", "executed_at": clock[0].isoformat()}))
    signature = hmac.digest(key, evidence_signature_payload(rerun), "sha256").hex()
    rotated.registry.register_evidence(
        rerun, artifact, authorize=lambda db: rotated.authorize_upload(db, rerun, signature))
    prior = EvidenceReference(evidence_id=record.id, record_fingerprint=record.fingerprint)
    rotated.report_evidence(EvidenceReport(
        evidence_id=rerun.id, record_fingerprint=rerun.fingerprint, supersedes=prior,
        signature=hmac.digest(key, rerun_signature_payload(rerun, prior), "sha256").hex()))
    assert assess(rotated, request)["eligibility"] == "eligible"
    archive.write_bytes(rotated.trust.canonical_bytes())
    with pytest.raises(ValueError):
        archive_trust(tmp_path, service.trust)


def test_shared_grant_single_use_and_credential_revocation(tmp_path):
    service, request, _, _, _ = start(tmp_path)
    result = assess(service, request)
    service.decide(session(service, "release"), result["assessment_id"], approval("release"))
    gate = DeploymentGate(service)
    actor = session(service, "deploy")
    grant = gate.issue(actor, AGENT, binding(result))
    body = DeploymentBinding(candidate_fingerprint=request.candidate_fingerprint, target=TARGET)
    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = list(pool.map(lambda _: gate.consume(actor, AGENT, grant["grant_id"], body), range(2)))
    assert sorted(item["status"] for item in attempts) == ["denied", "initiated"]
    unused = gate.issue(actor, AGENT, binding(result))
    data = config()
    data["actors"][-1]["credentials"] = [credential("new-deployer-token")]
    updated = Governance(service.registry, LocalTrust.model_validate(data), service.clock)
    updated.activate_trust()
    with pytest.raises(Unauthorized):
        session(updated, "deploy")
    stale = DeploymentGate(updated).consume(actor, AGENT, unused["grant_id"], body)
    assert stale == {"status": "denied", "reason": "server_trust_stale"}
    new = session(updated, "new-deployer-token")
    assert DeploymentGate(updated).consume(new, AGENT, unused["grant_id"], body)["reason"] == "fresh_assessment_required"


def test_cli_archives_before_activation_and_keeps_secrets_out_of_output(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.json"
    database = tmp_path / "registry.sqlite3"
    trust_config = LocalTrust.model_validate(config())
    path.write_bytes(trust_config.canonical_bytes())
    monkeypatch.setenv("AGENT_RELEASE_LAB_TRUST", str(path))
    monkeypatch.setenv("AGENT_RELEASE_LAB_DB", str(database))
    monkeypatch.delenv("AGENT_RELEASE_LAB_TRUST_ARCHIVE", raising=False)
    monkeypatch.setattr("sys.argv", ["trust", "activate"])
    with pytest.raises(SystemExit):
        trust_cli.main()
    assert not database.exists()
    monkeypatch.setenv("AGENT_RELEASE_LAB_TRUST_ARCHIVE", str(tmp_path))
    trust_cli.main()
    assert json.loads(capsys.readouterr().out) == {"generation": 1, "fingerprint": trust_config.fingerprint}
    assert (tmp_path / (trust_config.fingerprint + ".trust-archive")).read_bytes() == path.read_bytes()


def test_expiry_during_advice_cannot_persist_result_or_change_gate(tmp_path):
    service, request, _, _, clock = start(tmp_path)
    assessment = assess(service, request)
    aid = assessment["assessment_id"]
    store = AdvisoryStore(service)

    class SlowFake:
        def review(self, request):
            clock[0] += timedelta(days=1)
            return ProviderReply(b'{"findings":[]}', "fictional", Usage(input_tokens=7, output_tokens=3, source="provider"))

    with pytest.raises(Unauthorized):
        store.run(session(service, "release"), aid, ReviewerConfig(), SlowFake())
    alternate = session(service, "alternate")
    assert store.list(alternate, aid) == []
    assert service.get_assessment(alternate, aid) == assessment


@pytest.mark.parametrize("operation", ["issue", "consume"])
@pytest.mark.parametrize("failure,status,reason", [
    ("expiry", 401, "invalid_session"), ("rotation", 409, "server_trust_stale"),
])
def test_deployment_session_changes_after_authentication(tmp_path, monkeypatch, operation, failure, status, reason):
    service, request, _, _, clock = start(tmp_path)
    result = assess(service, request)
    service.decide(session(service, "release"), result["assessment_id"], approval("release"))
    gate = DeploymentGate(service)
    path = f"/v1/governance/agents/{AGENT}/deployment-grants"
    payload = binding(result).model_dump()
    grant_id = None
    if operation == "consume":
        grant_id = gate.issue(session(service, "deploy"), AGENT, binding(result))["grant_id"]
        path += f"/{grant_id}/consume"
        payload.pop("assessment_id")

    authenticate = service.authenticate

    def change_after_auth(token_value):
        principal = authenticate(token_value)
        if failure == "expiry":
            clock[0] = principal.expires_at
        else:
            data = config()
            data["actors"][-1]["credentials"] = [credential("replacement")]
            Governance(service.registry, LocalTrust.model_validate(data), service.clock).activate_trust()
        return principal

    monkeypatch.setattr(service, "authenticate", change_after_auth)
    monkeypatch.setattr(api, "Governance", lambda registry, trust: service)

    async def attempt():
        app = create_app(service.registry.path, trust=service.trust)
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.post(path, json=payload, headers={"Authorization": "Bearer " + token("deploy")})
            assert response.status_code == status
            assert response.json() == {"status": "denied", "reason": reason}
            if status == 401:
                assert response.headers["www-authenticate"] == "Bearer"

    asyncio.run(attempt())
    with service.registry.transaction() as db:
        events = db.execute("SELECT actor, details FROM governance_audit WHERE event='deployment_denied'").fetchall()
        assert len(events) == 1 and events[0][0] == "deploy"
        details = json.loads(events[0][1])
        assert details["operation"] == operation and details["reason"] == reason
        assert details["grant_id"] == grant_id and details["candidate_fingerprint"] == request.candidate_fingerprint
        assert db.execute("SELECT COUNT(*) FROM deployment_grants").fetchone()[0] == int(operation == "consume")
        assert not db.execute("SELECT 1 FROM simulated_deployments").fetchone()


def test_equivalent_expiry_with_different_archive_fingerprint_stops_activation(tmp_path, monkeypatch):
    data = config()
    original = LocalTrust.model_validate(data)
    item = data["actors"][0]["credentials"][0]
    item["expires_at"] = item["expires_at"].astimezone(timezone(timedelta(hours=1)))
    other = LocalTrust.model_validate(data)
    assert original == other and original.fingerprint != other.fingerprint
    path = tmp_path / "active.json"
    path.write_bytes(original.canonical_bytes())
    archive = tmp_path / (original.fingerprint + ".trust-archive")
    archive.write_bytes(other.canonical_bytes())
    database = tmp_path / "registry.sqlite3"
    monkeypatch.setenv("AGENT_RELEASE_LAB_TRUST", str(path))
    monkeypatch.setenv("AGENT_RELEASE_LAB_TRUST_ARCHIVE", str(tmp_path))
    monkeypatch.setenv("AGENT_RELEASE_LAB_DB", str(database))
    monkeypatch.setattr("sys.argv", ["trust", "activate"])
    with pytest.raises(SystemExit) as stopped:
        trust_cli.main()
    assert stopped.value.code != 0 and not database.exists()
    assert archive.read_bytes() == other.canonical_bytes()


def test_upload_proof_survives_rotation_without_becoming_assessment_evidence(tmp_path):
    service, request, _, _, _ = start(tmp_path)
    archive_trust(tmp_path, service.trust)
    record, artifact = service.registry.get_evidence("synthetic-regression")
    upload = Evidence.from_json(canonical_json(record.model_dump(mode="json") | {"id": "upload-only"}))
    mac = hmac.digest(EVIDENCE_KEY, evidence_signature_payload(upload), "sha256").hex()
    for _ in range(2):
        service.registry.register_evidence(
            upload, artifact, authorize=lambda db: service.authorize_upload(db, upload, mac))
    result = assess(service, request)
    assert result["eligibility"] == "blocked"
    assert any(r["code"] == "evidence_proof_missing" for r in result["reasons"])
    events = service.audit(session(service, "release"), AGENT)
    uploads = [e for e in events if e["event"] == "evidence_registered"]
    assert len(uploads) == 1 and mac not in json.dumps(events)
    data = config()
    data["producer_keys"]["runner"] = sha256(b"replacement synthetic producer")
    rotated = Governance(service.registry, LocalTrust.model_validate(data), service.clock)
    rotated.activate_trust()
    fingerprint = uploads[0]["details"]["trust_fingerprint"]
    archived = LocalTrust.from_json((tmp_path / (fingerprint + ".trust-archive")).read_bytes())
    assert rotated.verify_historical_upload(upload.id, archived)
    assert not rotated.verify_historical_upload(upload.id, rotated.trust)
    assert not rotated.verify_historical_upload(record.id, archived)
    with service.registry.transaction(write=True) as db:
        assert db.execute("SELECT signature FROM governance_upload_proofs").fetchall() == [(mac,)]
        db.execute("UPDATE governance_upload_proofs SET signature=?", ("0" * 64,))
    assert not rotated.verify_historical_upload(upload.id, archived)
