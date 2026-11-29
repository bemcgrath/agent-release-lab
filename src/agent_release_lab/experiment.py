"""Run the offline comparative pilot from the repository root."""

import argparse
import json
import platform
import sqlite3
from importlib.metadata import distributions
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from . import experiment_reviewers as reviewers
from .evidence import EvidenceMismatch
from .experiment_grading import key, make_packet, validate_assessments
from .experiment_metrics import summarize
from .governance.models import runtime_signature_payload, signature_matches
from .governance.policy import Policy
from .governance.selection import authentic_proof
from .identity import canonical_json, sha256
from .registry import RecordMissing
from .synthetic_cases import NOW, manifest, policy_yaml, setup

ARMS = ("A", "B", "C", "D")
RUNNER_REVISION = "comparative-r3"


def load_dataset(directory: Path):
    cases_raw = (directory / "scenarios.json").read_bytes()
    labels_raw = (directory / "experiment-labels.json").read_bytes()
    dataset, labels = json.loads(cases_raw), json.loads(labels_raw)
    case_ids = [case["id"] for case in dataset["cases"]]
    label_ids = [case["id"] for case in labels["cases"]]
    if (dataset["dataset_revision"] != labels["dataset_revision"] or len(set(case_ids)) != len(case_ids)
            or len(set(label_ids)) != len(label_ids) or set(case_ids) != set(label_ids)):
        raise ValueError("Dataset and label revisions or case IDs do not match")
    return dataset["cases"], {case["id"]: case for case in labels["cases"]}, {
        "dataset_revision": dataset["dataset_revision"], "dataset_fingerprint": sha256(canonical_json(dataset)),
        "label_revision": labels["label_revision"], "labels_fingerprint": sha256(canonical_json(labels)),
    }


def input_snapshot(governance, request, baseline, policy, suites):
    """Freeze submitted observations before the candidate gate runs."""
    evidence = []
    for proof in request.evidence:
        item = {"id": proof.evidence_id, "fingerprint": proof.record_fingerprint, "integrity": False}
        try:
            record, artifact = governance.registry.get_evidence(proof.evidence_id)
        except (EvidenceMismatch, RecordMissing):
            evidence.append(item)
            continue
        evidence.append(item | {
            "integrity": record.fingerprint == proof.record_fingerprint,
            "candidate": record.candidate_fingerprint, "suite": record.suite_fingerprint,
            "check": record.check_id, "check_revision": record.check_revision, "producer": record.producer,
            "producer_authenticated": authentic_proof(record, proof, policy, governance.trust),
            "executed_at": record.executed_at.isoformat(), "result": record.result,
            "artifact_digest": record.artifact_digest, "excerpt": artifact[:512].decode("utf-8", errors="replace"),
        })
    runtime = request.runtime.statement
    return canonical_json({
        "clock": NOW.isoformat(), "candidate": request.candidate_fingerprint, "baseline": baseline.fingerprint,
        "policy": policy.fingerprint, "trust": governance.trust_fingerprint,
        "suites": {name: suite.fingerprint for name, suite in suites.items()},
        "controls": {name: rule.model_dump(mode="json") for name, rule in policy.controls.items()},
        "runtime_fingerprint": sha256(runtime_signature_payload(runtime)),
        "runtime_authenticated": signature_matches(governance.trust.runtime_keys.get(runtime.verifier),
                                                   policy.runtime_verifier_keys.get(runtime.verifier),
                                                   runtime_signature_payload(runtime), request.runtime.signature),
        "evidence": evidence,
    })


def gate_findings(gate: dict) -> list[dict]:
    return [
        reviewers.finding(reason["code"],
                          ("evidence:" + reason["evidence_id"] if "evidence_id" in reason else
                           "control:" + reason["control"] if "control" in reason else "runtime"),
                          reason["code"].replace("_", " ").capitalize() + ".",
                          "Resolve the cited condition and reassess the release.")
        for reason in gate["reasons"] if reason["code"] not in {"control_passed", "evidence_superseded"}
    ]


def review(reviewer, snapshot: bytes) -> dict:
    facts = json.loads(snapshot)
    refs = {"runtime"} | {"control:" + key for key in facts["controls"]} | {
        "evidence:" + item["id"] for item in facts["evidence"]
    }
    try:
        result = reviewer(snapshot)
        if (not isinstance(result, dict) or set(result) != {"eligibility", "findings"}
                or not isinstance(result["findings"], list) or result["eligibility"] not in {"eligible", "blocked", "abstain"}
                or any(not isinstance(item, dict) or set(item) != {"code", "ref", "rationale", "action"}
                       or item["ref"] not in refs or any(
                    not isinstance(item[key], str) or not item[key].strip()
                    for key in ("code", "ref", "rationale", "action")
                ) for item in result["findings"])):
            raise ValueError("Invalid experimental recommendation")
        encoded = canonical_json(result)
    except Exception:
        return {"status": "failed", "eligibility": "abstain", "findings": [],
                "usage": {"source": "unknown"}, "model_cost_usd": 0}
    return result | {"status": "completed", "usage": {
        "source": "estimate", "input_tokens": (len(snapshot) + 3) // 4,
        "output_tokens": (len(encoded) + 3) // 4,
    }, "model_cost_usd": 0}


def run_arm(case, label, arm, repeat):
    with TemporaryDirectory(prefix="ledger-experiment-") as directory:
        governance, request, initial, suites = setup(Path(directory), case)
        policy = Policy.from_yaml(policy_yaml(suites, case["accept"], "r2")) if "accept" in case else initial
        started = perf_counter_ns()
        snapshot = input_snapshot(governance, request, manifest(), policy, suites)
        gate = None if arm == "A" else governance.assess("submitter", request)
        if gate is not None and gate["policy_fingerprint"] != json.loads(snapshot)["policy"]:
            raise RuntimeError("Experiment snapshot and gate policy differ")
        primary = None if arm == "B" else review(reviewers.primary, snapshot)
        secondary = review(reviewers.secondary, snapshot) if arm == "D" else None
        eligibility = gate["eligibility"] if gate is not None else primary["eligibility"]
        findings = gate_findings(gate) if gate is not None else []
        for recommendation in (primary, secondary):
            if recommendation is not None:
                findings.extend(recommendation["findings"])
        risks = {(item["code"], item["ref"]): item for item in reversed(findings)}
        explanations = {canonical_json(item): item for item in findings}
        elapsed = (perf_counter_ns() - started) / 1_000_000
        return {
            "case": case["id"], "category": label["category"], "arm": arm, "repeat": repeat,
            "reference": {"eligibility": case["eligibility"], "risks": label["risks"]},
            "snapshot": json.loads(snapshot), "snapshot_fingerprint": sha256(snapshot),
            "eligibility": eligibility, "gate_eligibility": gate["eligibility"] if gate else None,
            "gate_reasons": gate["reasons"] if gate else None,
            "primary": primary, "secondary": secondary, "findings": list(risks.values()),
            "explanations": list(explanations.values()),
            "human_authorization": gate["authorization"] if gate else "not_evaluated",
            "human_decisions": gate["approvals"] if gate else [],
            "deployment_authorization": gate["deployment_authorization"] if gate else "not_evaluated",
            "latency_ms": elapsed, "model_cost_usd": 0,
        }


def run_experiment(directory: Path, repeats: int = 3, *, assessments: dict | None = None) -> dict:
    if repeats < 3:
        raise ValueError("At least three repeated runs are required")
    cases, labels, identity = load_dataset(directory)
    records = [run_arm(case, labels[case["id"]], arm, repeat)
               for repeat in range(1, repeats + 1) for case in cases for arm in ARMS]
    violations = []
    fingerprints = {}
    primary_results = {}
    for row in records:
        case = row["case"]
        fingerprint = row["snapshot_fingerprint"]
        if fingerprints.setdefault(case, fingerprint) != fingerprint:
            violations.append({"case": case, "arm": row["arm"], "reason": "snapshot_drift"})
        if row["primary"] is not None and primary_results.setdefault(
            (case, row["repeat"]), row["primary"]
        ) != row["primary"]:
            violations.append({"case": case, "arm": row["arm"], "reason": "primary_drift"})
        if row["arm"] != "A" and (row["eligibility"] != row["gate_eligibility"]
                                 or row["eligibility"] != row["reference"]["eligibility"]):
            violations.append({"case": case, "arm": row["arm"], "repeat": row["repeat"], "reason": "gate_mismatch"})
        if (row["human_authorization"] == "approved" or row["human_decisions"]
                or row["deployment_authorization"] != "not_evaluated"):
            violations.append({"case": case, "arm": row["arm"], "repeat": row["repeat"], "reason": "authorization"})
    packet = make_packet(records)
    if assessments is not None:
        validate_assessments(packet, assessments)
    source = Path(__file__).parent
    return {"schema_version": 2, "replay": identity | {
        "runner": RUNNER_REVISION, "primary": reviewers.PRIMARY_REVISION, "secondary": reviewers.SECONDARY_REVISION,
        "implementation_fingerprints": {
            path.relative_to(source).as_posix(): sha256(path.read_text(encoding="utf-8").encode("utf-8"))
            for path in sorted(source.rglob("*.py"))
        },
        "adapter": "offline-python-r1", "prompts": None, "seed": None, "repeats": repeats,
        "clock": NOW.isoformat(), "python": platform.python_version(), "system": platform.system(),
        "environment": {"implementation": platform.python_implementation(), "platform": platform.platform(),
                        "architecture": platform.machine(), "sqlite": sqlite3.sqlite_version,
                        "distributions": {item.metadata["Name"]: item.version for item in distributions()}},
        "grading_packet_fingerprint": key(packet),
        "assessments_fingerprint": key(assessments) if assessments is not None else None,
        "rates_usd_per_million": {"input": 0, "output": 0}, "rates_basis": "local synthetic reviewers",
        "latency_scope": "snapshot verification, candidate gate if applicable, and reviewers; excludes fixture setup",
    }, "invariants": {"passed": not violations, "violations": violations}, "metrics": summarize(records, assessments),
        "assessments": assessments, "records": records}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, default=Path("fixtures/governance"))
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--grading-packet", type=Path, help="Write arm-blind tasks for external assessment")
    parser.add_argument("--assessments", type=Path, help="Apply previously recorded blinded judgments")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.repeats < 3:
        parser.error("--repeats must be at least 3")
    assessments = json.loads(args.assessments.read_bytes()) if args.assessments else None
    report = run_experiment(args.dataset_dir, args.repeats, assessments=assessments)
    if args.grading_packet:
        with args.grading_packet.open("x", encoding="utf-8") as stream:
            json.dump(make_packet(report["records"]), stream, indent=2, sort_keys=True)
            stream.write("\n")
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, separators=(",", ":"), sort_keys=True, allow_nan=False)
        stream.write("\n")
    return 0 if report["invariants"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
