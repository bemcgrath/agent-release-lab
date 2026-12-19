import json
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from agent_release_lab.main import create_app


def uid(i):
    return str(UUID(int=i))


def run(i):
    return dict(id=uid(i), environmentId="lab", cdsBotId=uid(3), testSetId=uid(4),
                totalTestCases=2, state="Completed", testCasesResults=[
                    dict(testCaseId=uid(n), state="Completed", metricsResults=[
                        dict(type="ExactMatch", result=dict(status="Fail" if n == i else "Pass",
                                                            aiResultReason="untrusted text")),
                        dict(type="CompareMeaning", result=dict(status="Pass")),
                    ]) for n in (1, 2)])


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(tmp_path / "unused.db")) as session:
        yield session
    assert not (tmp_path / "unused.db").exists()


def compare(client, candidate):
    return client.post("/v1/copilot/compare", json={
        "baseline": json.dumps(run(1)),
        "candidate": candidate if isinstance(candidate, str) else json.dumps(candidate)
    })


def test_equal_scores_can_hide_regressions(client):
    candidate = run(2)
    candidate["testCasesResults"].reverse()
    response = compare(client, candidate)
    assert response.status_code == 200
    assert "untrusted text" not in response.text
    report = response.json()
    assert report["baseline_passed"] == report["candidate_passed"] == 1
    assert report["regressions"] == 1
    assert report["rows"][0]["case"] == uid(2)
    assert [row["change"] for row in report["rows"]] == ["Regression", "Fixed", "Stable", "Stable"]
    assert "compare.html" in client.get("/").text
    assert client.get("/dashboard-assets/compare.html").status_code == 200


@pytest.mark.parametrize("change", [
    {"id": uid(1)}, {"state": "Running"}, {"totalTestCases": 3}, {"totalTestCases": True},
    {"environmentId": "other"}, {"cdsBotId": uid(10)}, {"testSetId": uid(10)},
    {"mcsConnectionId": "other"},
])
def test_incompatible(client, change):
    assert compare(client, run(2) | change).status_code == 422


@pytest.mark.parametrize("change", [
    {"testCaseId": uid(2)}, {"testCaseId": uid(9)}, {"state": "Error"}, {"metricsResults": []},
    {"metricsResults": [dict(type="ExactMatch", result=dict(status="Pass"))] * 2},
    {"metricsResults": [dict(type="ExactMatch", result=dict(status="Fail"))]},
])
def test_case_coverage(client, change):
    candidate = run(2)
    candidate["testCasesResults"][0].update(change)
    assert compare(client, candidate).status_code == 422


@pytest.mark.parametrize("change", [{"status": "Unknown"}, {"errorReason": "GraderCreationFailed"}])
def test_metric_error(client, change):
    candidate = run(2)
    candidate["testCasesResults"][0]["metricsResults"][0]["result"].update(change)
    assert compare(client, candidate).status_code == 422


def test_duplicate_keys(client):
    candidate = json.dumps(run(2))
    assert compare(client, candidate.replace('"status":', '"status":"Fail","status":', 1)).status_code == 422


def test_fractional_metadata_and_metric_failure_within_failing_case(client):
    candidate = run(1)
    candidate["id"] = uid(8)
    result = candidate["testCasesResults"][0]["metricsResults"][1]["result"]
    result.update(status="Fail", data={"score": 0.24})
    report = compare(client, candidate).json()
    assert report["regressions"] == 1
    assert report["rows"][1]["change"] == "Still failing"
    assert "score" not in json.dumps(report)
