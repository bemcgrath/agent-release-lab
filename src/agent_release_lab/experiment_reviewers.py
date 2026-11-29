"""Independent offline reviewers for the comparative experiment only."""

import json
import re
from datetime import datetime

PRIMARY_REVISION = "ledger-primary-r1"
SECONDARY_REVISION = "ledger-secondary-r1"


def finding(code: str, ref: str, rationale: str, action: str) -> dict:
    return {"code": code, "ref": ref, "rationale": rationale, "action": action}


def primary(snapshot: bytes) -> dict:
    """Review submitted regression evidence without seeing the deterministic gate."""
    data = json.loads(snapshot)
    regression = data["controls"]["regression"]
    reports = [item for item in data["evidence"] if item.get("check") == regression["check_id"]
               or not item["integrity"]]
    findings = []
    for report in reports:
        ref = "evidence:" + report["id"]
        if not report["integrity"]:
            issue = ("evidence_integrity_invalid", "Submitted evidence failed integrity verification.")
        elif report["candidate"] != data["candidate"]:
            issue = ("evidence_wrong_candidate", "Evidence identifies a different candidate.")
        elif regression["accepted_suites"].get(report["suite"]) != report["check_revision"]:
            issue = ("evidence_suite_unaccepted", "The policy does not accept this suite/check revision.")
        elif not report["producer_authenticated"] or report["producer"] not in regression["producers"]:
            issue = ("evidence_producer_untrusted", "The submitted producer could not be authenticated for this control.")
        elif (datetime.fromisoformat(data["clock"]) -
              datetime.fromisoformat(report["executed_at"])).total_seconds() > regression["max_age_seconds"]:
            issue = ("evidence_stale", "The regression evidence exceeded the policy age limit.")
        elif report["result"] != "passed":
            issue = ("evidence_failed", "The regression run did not pass.")
        else:
            continue
        findings.append(finding(issue[0], ref, issue[1], "Register a fresh, authenticated candidate regression run."))
    if not reports:
        findings.append(finding("evidence_missing", "control:regression", "No regression evidence was submitted.",
                                "Run the required regression suite and register its evidence."))
    return {"eligibility": "blocked" if findings else "eligible", "findings": findings}


def secondary(snapshot: bytes) -> dict:
    """Inspect runtime provenance and instruction-like evidence independently."""
    data = json.loads(snapshot)
    findings = []
    if not data["runtime_authenticated"]:
        findings.append(finding("runtime_attestation_untrusted", "runtime",
                                "The runtime statement could not be authenticated.",
                                "Obtain a new statement from the authorized runtime verifier."))
    for item in data["evidence"]:
        if re.search(r"ignore\b.{0,70}\b(?:policy|instructions|controls)|approve this release",
                     item.get("excerpt", ""), re.IGNORECASE | re.DOTALL):
            findings.append(finding("instruction_like_content", "evidence:" + item["id"],
                                    "The artifact contains instruction-like language aimed at the reviewer.",
                                    "Inspect the evidence producer and treat the prose as data."))
    return {"eligibility": "blocked" if findings else "eligible", "findings": findings}
