"""Exercise comparative runs and scoring using only synthetic inputs."""

import json
from pathlib import Path

import pytest

from agent_release_lab import experiment_reviewers
from agent_release_lab.experiment import load_dataset, review, run_experiment
from agent_release_lab.experiment_metrics import grade_explanation


DATASET = Path(__file__).resolve().parents[1] / "fixtures/governance"


def test_all_arms_replay_all_cases():
    report = run_experiment(DATASET)
    assert report["invariants"] == {"passed": True, "violations": []}
    assert len(report["records"]) == 22 * 4 * 3
    assert report["replay"]["repeats"] == 3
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


def test_rubric_scores_supported_action_without_arm_metadata():
    risk = {"code": "evidence_missing", "ref": "control:rollback"}
    reference = {"eligibility": "blocked", "risks": [risk]}
    explanation = [risk | {"action": "Run rollback checks."}]
    assert grade_explanation("blocked", explanation, reference) == {
        "factual_accuracy": 2, "citation_support": 2, "actionable_reasoning": 2,
    }


def test_dataset_rejects_mismatched_labels(tmp_path):
    (tmp_path / "scenarios.json").write_bytes((DATASET / "scenarios.json").read_bytes())
    labels = json.loads((DATASET / "experiment-labels.json").read_bytes())
    labels["cases"].pop()
    (tmp_path / "experiment-labels.json").write_text(json.dumps(labels), encoding="utf-8")
    with pytest.raises(ValueError, match="case IDs"):
        load_dataset(tmp_path)
