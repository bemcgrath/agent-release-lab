"""Read-only comparison of two Copilot Studio maker evaluation responses."""

import json
from typing import Annotated, Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException
from pydantic import ConfigDict, Field

from .api import _json_body
from .identity import Identifier, Record, _unique_object, _reject_number


class ProviderFields(Record):
    # Ignore unneeded provider metadata, including generated explanations.
    model_config = ConfigDict(strict=True, extra="ignore")


class Result(ProviderFields):
    status: Literal["Pass", "Fail"]
    errorReason: None = None


class Metric(ProviderFields):
    type: Literal["AllKeywordMatch", "AnyKeywordMatch", "CapabilityUse", "CompareMeaning",
                  "CustomLabels", "ExactMatch", "GeneralQuality", "TextSimilarity"]
    result: Result


class Case(ProviderFields):
    testCaseId: UUID
    state: Literal["Completed"]
    metricsResults: Annotated[list[Metric], Field(min_length=1)]


class Run(ProviderFields):
    id: UUID
    environmentId: Identifier
    cdsBotId: UUID
    testSetId: UUID
    mcsConnectionId: Identifier | None = None
    state: Literal["Completed"]
    totalTestCases: Annotated[int, Field(gt=0)]
    testCasesResults: list[Case]

    @classmethod
    def from_json(cls, raw: str | bytes):
        # Provider metadata can contain fractional scores. Check for duplicate
        # keys before validating the original bytes, without coercing fields.
        json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_number)
        return cls.model_validate_json(raw)

    def scores(self):
        scores = {}
        for case in self.testCasesResults:
            if case.testCaseId in scores:
                raise ValueError("Duplicate test case ID")
            metrics = {m.type: m.result.status for m in case.metricsResults}
            if len(metrics) != len(case.metricsResults):
                raise ValueError("Repeated metric type within one case")
            scores[case.testCaseId] = metrics
        if len(scores) != self.totalTestCases:
            raise ValueError("Case count differs from the reported total")
        return scores


class Files(Record):
    baseline: str
    candidate: str


class Pair(Record):
    baseline: Run
    candidate: Run


def compare(pair: Pair) -> dict:
    a, b = pair.baseline, pair.candidate
    if a.id == b.id:
        raise ValueError("Select two different runs")
    if (a.environmentId, a.cdsBotId, a.testSetId, a.mcsConnectionId) != (
        b.environmentId, b.cdsBotId, b.testSetId, b.mcsConnectionId
    ):
        raise ValueError("Environment, bot, test set or connection differs")
    before, after = a.scores(), b.scores()
    if before.keys() != after.keys():
        raise ValueError("Test case coverage differs")
    rows = []
    for case, old in before.items():
        new = after[case]
        if old.keys() != new.keys():
            raise ValueError("Metric coverage differs")
        for metric, previous in old.items():
            current = new[metric]
            if previous == current:
                change = "Still failing" if current == "Fail" else "Stable"
            else:
                change = "Regression" if current == "Fail" else "Fixed"
            rows.append(dict(case=str(case), metric=metric, baseline=previous,
                             candidate=current, change=change))
    order = ["Regression", "Still failing", "Fixed", "Stable"]
    rows.sort(key=lambda r: (order.index(r["change"]), r["case"], r["metric"]))

    def passed(scores):
        return sum("Fail" not in metrics.values() for metrics in scores.values())

    return {
        "schema": 1, "purpose": "Unverified comparison only. No release authorization.",
        "bot": str(a.cdsBotId), "test_set": str(a.testSetId), "environment": a.environmentId,
        "baseline_run": str(a.id), "candidate_run": str(b.id), "total": len(before),
        "baseline_passed": passed(before), "candidate_passed": passed(after),
        "regressions": sum(r["change"] == "Regression" for r in rows), "rows": rows,
    }


def configure_comparison(app: FastAPI):
    @app.post("/v1/copilot/compare")
    def comparison(files: Files = Depends(_json_body(Files))):
        try:
            pair = Pair(baseline=Run.from_json(files.baseline), candidate=Run.from_json(files.candidate))
        except (ValueError, RecursionError) as exc:
            raise HTTPException(422, "Expected complete run details with Pass or Fail metrics") from exc
        try:
            return compare(pair)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
