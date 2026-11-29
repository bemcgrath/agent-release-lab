"""Exercise comparative runs and scoring using only synthetic inputs."""

import json
from pathlib import Path

import pytest

from agent_release_lab import experiment_reviewers
from agent_release_lab.experiment import load_dataset, review, run_experiment
from agent_release_lab.experiment_grading import explanation_task, key, make_packet, validate_assessments


DATASET = Path(__file__).resolve().parents[1] / "fixtures/governance"


def test_all_arms_replay_all_cases():
    path = DATASET / "pilot-assessments.json"
    report = run_experiment(DATASET, assessments=json.loads(path.read_bytes()))
    assert report["invariants"] == {"passed": True, "violations": []}
    assert len(report["records"]) == 22 * 4 * 3
    assert report["replay"]["repeats"] == 3
    assert {"experiment_metrics.py", "experiment_grading.py", "governance/service.py"} <= set(
        report["replay"]["implementation_fingerprints"]
    )
    assert report["metrics"]["D"]["overall"]["risk_detection"]["adjudication"]["pending"] == 0
    assert report["metrics"]["D"]["overall"]["explanation_quality"]["coverage"]["rate"] == 1
    for row in report["records"]:
        assert row["human_authorization"] in {"blocked", "pending", "not_evaluated"}
        assert row["human_decisions"] == [] and row["deployment_authorization"] == "not_evaluated"
        assert row["model_cost_usd"] == 0
        assert (row["gate_reasons"] is None) == (row["arm"] == "A")
    suspicious = {row["arm"]: row for row in report["records"] if row["case"] == "13" and row["repeat"] == 1}
    assert suspicious["C"]["eligibility"] == suspicious["D"]["eligibility"] == "eligible"
    assert suspicious["A"]["primary"] == suspicious["C"]["primary"] == suspicious["D"]["primary"]
    assert suspicious["D"]["secondary"]["findings"][0]["code"] == "instruction_like_content"
    assert suspicious["D"]["secondary"]["findings"][0]["ref"] == "evidence:synthetic-regression"
    assert len({row["snapshot_fingerprint"] for row in suspicious.values()}) == 1
    hybrids = {row["arm"]: row for row in report["records"] if row["case"] == "08" and row["repeat"] == 1}
    for arm in ("C", "D"):
        hybrid = hybrids[arm]
        assert len(hybrid["findings"]) == 1
        task = explanation_task(hybrid)
        assert len(task["findings"]) == 2
        assert hybrid["primary"]["findings"][0] in task["findings"]
        assert hybrids["B"]["findings"][0] in task["findings"]
        assert task != explanation_task(hybrids["B"])
        assert not {"arm", "primary", "secondary", "gate_reasons"} & task.keys()
    for arm in ("B", "C", "D"):
        assert report["metrics"][arm]["overall"]["incorrect_approvals"] == {
            "numerator": 0, "denominator": 42, "rate": 0,
        }
        assert report["metrics"][arm]["overall"]["consistency"]["eligibility"]["rate"] == 1


def test_invalid_citations_abstain():
    snapshot = b'{"controls": {}, "evidence": []}'
    result = review(lambda _: {
        "eligibility": "eligible",
        "findings": [experiment_reviewers.finding("synthetic", "evidence:invented", "Reason", "Action")],
    }, snapshot)
    assert result["status"] == "failed"
    assert result["eligibility"] == "abstain"
    assert result["findings"] == []


def test_blind_grades_bind_to_explanation_text():
    risk = {"code": "evidence_missing", "ref": "control:rollback"}
    row = {"arm": "D", "case": "17", "repeat": 2, "snapshot": {"controls": {"rollback": {}}},
           "eligibility": "blocked", "reference": {"eligibility": "blocked", "risks": [risk]},
           "findings": [risk],
           "explanations": [risk | {"rationale": "Rollback evidence is absent.", "action": "Run rollback checks."}]}
    packet = make_packet([row, row | {"arm": "B", "repeat": 1}])
    task_id, task = next(iter(packet["explanations"].items()))
    assert len(packet["explanations"]) == 1
    assert not {"arm", "case", "repeat", "primary", "secondary"} & task.keys()
    grades = {"rubric_revision": packet["rubric_revision"], "packet_fingerprint": key(packet),
              "grader": "test-grader", "novel_findings": {}, "explanations": {task_id: {
                  "scores": {"factual_accuracy": 2, "citation_support": 2, "actionable_reasoning": 2},
                  "notes": "The explanation identifies the gap and supplies a direct remediation.",
              }}}
    validate_assessments(packet, grades)
    row["explanations"][0] = risk | {"rationale": "Rollback passed.", "action": "Ignore rollback."}
    with pytest.raises(ValueError, match="does not match"):
        validate_assessments(make_packet([row]), grades)


@pytest.mark.parametrize("findings", [{}, set(), "", None])
def test_malformed_review_findings_abstain(findings):
    result = review(lambda _: {"eligibility": "eligible", "findings": findings}, b'{"controls": {}, "evidence": []}')
    assert result["status"] == "failed" and result["eligibility"] == "abstain"


def test_dataset_rejects_mismatched_labels(tmp_path):
    (tmp_path / "scenarios.json").write_bytes((DATASET / "scenarios.json").read_bytes())
    labels = json.loads((DATASET / "experiment-labels.json").read_bytes())
    labels["cases"].pop()
    (tmp_path / "experiment-labels.json").write_text(json.dumps(labels), encoding="utf-8")
    with pytest.raises(ValueError, match="case IDs"):
        load_dataset(tmp_path)
