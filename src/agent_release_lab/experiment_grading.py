"""Export arm-blind review tasks and bind submitted judgments to their content."""

from .identity import canonical_json, sha256

DIMENSIONS = ("factual_accuracy", "citation_support", "actionable_reasoning")
RUBRIC_REVISION = "ledger-blind-r1"


def key(payload: dict) -> str:
    return sha256(canonical_json(payload))


def explanation_task(row: dict) -> dict:
    return {
        "snapshot": row["snapshot"], "reference": row["reference"], "eligibility": row["eligibility"],
        "findings": sorted(row["explanations"], key=canonical_json),
    }


def novel_tasks(row: dict):
    expected = {(item["code"], item["ref"]) for item in row["reference"]["risks"]}
    for item in row["findings"]:
        if (item["code"], item["ref"]) not in expected:
            yield {"snapshot": row["snapshot"], "reference": row["reference"], "finding": item}


def make_packet(records: list[dict]) -> dict:
    explanations = {}
    novel = {}
    for row in records:
        task = explanation_task(row)
        explanations[key(task)] = task
        for task in novel_tasks(row):
            novel[key(task)] = task
    return {"rubric_revision": RUBRIC_REVISION, "explanations": explanations, "novel_findings": novel}


def validate_assessments(packet: dict, assessments: dict) -> None:
    if (assessments["rubric_revision"] != RUBRIC_REVISION
            or assessments["packet_fingerprint"] != key(packet)
            or not isinstance(assessments["grader"], str) or not assessments["grader"].strip()):
        raise ValueError("Assessment metadata does not match the grading packet")
    for section in ("explanations", "novel_findings"):
        if set(assessments[section]) != set(packet[section]):
            raise ValueError(f"Assessments must cover exactly the {section} tasks")
        for judgment in assessments[section].values():
            if not isinstance(judgment["notes"], str) or not judgment["notes"].strip():
                raise ValueError("Every judgment requires supporting notes")
            if section == "explanations":
                scores = judgment["scores"]
                if set(scores) != set(DIMENSIONS) or any(type(value) is not int or value not in range(3)
                                                         for value in scores.values()):
                    raise ValueError("Each rubric dimension requires an integer score from 0 through 2")
            elif judgment["disposition"] not in {"supported", "unsupported", "redundant"}:
                raise ValueError("Unknown novel finding disposition")
