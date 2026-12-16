"""Target-bound grants and atomic initiation against the simulated local target."""

from datetime import datetime, timedelta
from uuid import uuid4

from ..identity import Digest, Identifier, Record
from ..registry import RecordConflict, RecordMissing
from .service import Governance, InvalidSession

TARGET = "local-simulator"
GRANT_LIFETIME = timedelta(minutes=5)


class DeploymentBinding(Record):
    candidate_fingerprint: Digest
    target: Identifier


class DeploymentRequest(DeploymentBinding):
    assessment_id: Identifier


class DeploymentGate:
    def __init__(self, governance: Governance):
        self.governance = governance
        self.registry = governance.registry
        with self.registry.transaction(write=True) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS deployment_grants (
                    id TEXT PRIMARY KEY NOT NULL, agent_id TEXT NOT NULL, actor TEXT NOT NULL,
                    assessment_id TEXT NOT NULL REFERENCES governance_assessments(id),
                    candidate_fingerprint TEXT NOT NULL, target TEXT NOT NULL,
                    issued_at TEXT NOT NULL, expires_at TEXT NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS simulated_deployments (
                    grant_id TEXT PRIMARY KEY NOT NULL REFERENCES deployment_grants(id),
                    initiated_at TEXT NOT NULL
                )
            """)

    def _check_release(self, db, actor, agent, assessment_id, candidate_fingerprint, now):
        governance = self.governance
        try:
            assessed_agent, submitter, generation, request, decision = governance._assessment(db, assessment_id)
        except (RecordMissing, ValueError):
            return "assessment_unverifiable", {}
        if assessed_agent != agent or request.candidate_fingerprint != candidate_fingerprint:
            return "assessment_binding_mismatch", {}
        approvals = governance._approvals(db, assessment_id)
        roles = decision.get("required_roles", [])
        if (decision.get("eligibility") != "eligible" or not roles
                or governance._invalidated(db, assessment_id)
                or set(roles) != {approval["role"] for approval in approvals}
                or len({approval["actor"] for approval in approvals}) != len(roles)
                or any(approval["decision"] != "approve" or approval["actor"] == submitter
                       for approval in approvals)):
            return "historical_approval_required", {}
        if any(approval["actor"] == actor for approval in approvals):
            return "approver_cannot_deploy", {"approvals": approvals}
        active = governance._active(db, agent)
        try:
            candidate = self.registry.get_manifest(candidate_fingerprint)
            if candidate.agent_id != agent:
                return "assessment_binding_mismatch", {}
            current = governance._evaluate(db, candidate, request, active, now)
        except (RecordMissing, ValueError, RecursionError):
            return "current_inputs_unverifiable", {}
        audit = {
            "assessment_generation": generation,
            "active_generation": active["generation"] if active else None,
            "approvals": approvals,
            "reassessment": current,
        }
        if current["eligibility"] != "eligible":
            return "current_gate_blocked", audit
        if any(approval["actor"] not in governance.actors
               or not governance.actors[approval["actor"]].has(approval["role"], agent) for approval in approvals):
            return "approver_scope_changed", audit
        if (active is None or active["generation"] != generation
                or current != {key: value for key, value in decision.items() if key != "assessed_at"}):
            return "fresh_assessment_required", audit
        return None, audit

    def issue(self, actor: str, agent: str, request: DeploymentRequest) -> dict:
        return self._authorize(actor, agent, request, None)

    def consume(self, actor: str, agent: str, grant_id: str, binding: DeploymentBinding) -> dict:
        return self._authorize(actor, agent, binding, grant_id)

    def _authority_denial(self, actor, agent, trust):
        if trust is None or trust["fingerprint"] != self.governance.trust_fingerprint:
            return "server_trust_stale"
        try:
            self.governance._require_session(actor, trust)
        except InvalidSession:
            return "invalid_session"
        except RecordConflict:
            return "server_trust_stale"
        principal = self.governance.actors.get(actor)
        if principal is None or not principal.has("deployer", agent):
            return "deployer_scope_required"
        return None

    def _authorize(self, actor, agent, binding, grant_id):
        governance = self.governance
        with self.registry.transaction(write=True) as db:
            now = governance.clock()
            details = binding.model_dump(mode="json", include={"candidate_fingerprint", "target"})
            response_binding = details.copy()
            if grant_id is None:
                details["assessment_id"] = binding.assessment_id
            details["operation"] = "consume" if grant_id is not None else "issue"
            details["grant_id"] = grant_id
            trust = governance._trust_revision(db)
            if trust is not None:
                details.update(trust_fingerprint=trust["fingerprint"], trust_generation=trust["generation"])
            reason = self._authority_denial(actor, agent, trust)
            if reason is None and binding.target != TARGET:
                reason = "unknown_target"
            assessment_id = binding.assessment_id if grant_id is None else None
            if reason is None and grant_id is not None:
                grant = db.execute(
                    """SELECT actor, assessment_id, candidate_fingerprint, target, issued_at, expires_at
                       FROM deployment_grants WHERE id = ? AND agent_id = ?""", (grant_id, agent)
                ).fetchone()
                if grant is None:
                    reason = "grant_not_found"
                else:
                    issuer, assessment_id, candidate, target, issued, expires = grant
                    details["assessment_id"] = assessment_id
                    if issuer != actor or (candidate, target) != (binding.candidate_fingerprint, binding.target):
                        reason = "grant_binding_mismatch"
                    elif db.execute("SELECT 1 FROM simulated_deployments WHERE grant_id = ?", (grant_id,)).fetchone():
                        reason = "grant_already_consumed"
                    elif not datetime.fromisoformat(issued) <= now < datetime.fromisoformat(expires):
                        reason = "grant_expired"
            if reason is None:
                reason, evidence = self._check_release(db, actor, agent, assessment_id, binding.candidate_fingerprint, now)
                details.update(evidence)
            if reason is not None:
                governance._audit(db, agent, "deployment_denied", actor, now, details | {"reason": reason})
                return {"status": "denied", "reason": reason}
            if grant_id is None:
                grant_id = uuid4().hex
                expires = (now + GRANT_LIFETIME).isoformat()
                db.execute("INSERT INTO deployment_grants VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
                    grant_id, agent, actor, assessment_id, binding.candidate_fingerprint, binding.target,
                    now.isoformat(), expires,
                ))
                governance._audit(db, agent, "deployment_grant_issued", actor, now,
                                  details | {"grant_id": grant_id, "expires_at": expires})
                return {"status": "granted", "grant_id": grant_id, "expires_at": expires,
                        "assessment_id": assessment_id, **response_binding}
            db.execute("INSERT INTO simulated_deployments VALUES (?, ?)", (grant_id, now.isoformat()))
            governance._audit(db, agent, "deployment_grant_consumed", actor, now, details)
            return {"status": "initiated", "grant_id": grant_id, "initiated_at": now.isoformat(),
                    "assessment_id": assessment_id, **response_binding}
