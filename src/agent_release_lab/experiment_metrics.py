"""Score offline runs against frozen labels without exposing arm identity to the rubric."""

from collections import defaultdict
from itertools import combinations
from math import ceil
from statistics import mean, median


def risk_keys(items) -> set[tuple[str, str]]:
    return {(item["code"], item["ref"]) for item in items}


def fraction(numerator: int, denominator: int) -> dict:
    return {"numerator": numerator, "denominator": denominator,
            "rate": numerator / denominator if denominator else None}


def grade_explanation(eligibility, findings, reference) -> dict:
    """Provisional automated 0–2 rubric. Accept content and labels only."""
    predicted, expected = risk_keys(findings), risk_keys(reference["risks"])
    correct = eligibility == reference["eligibility"]
    supported = predicted & expected
    factual = 2 if correct and predicted == expected else int(correct or bool(supported))
    citation = 2 if predicted and predicted == supported else int(bool(supported))
    if not predicted and not expected and correct:
        citation = 2
    actionable = [item for item in findings if (item["code"], item["ref"]) in supported
                  and item.get("action") and item["action"] != "Resolve the cited condition and reassess the release."]
    action = 2 if actionable and len(actionable) == len(findings) else int(bool(actionable or supported))
    if not predicted and not expected and correct:
        action = 2
    return {"factual_accuracy": factual, "citation_support": citation, "actionable_reasoning": action}


def score(rows: list[dict]) -> dict:
    blocked = [row for row in rows if row["reference"]["eligibility"] == "blocked"]
    eligible = [row for row in rows if row["reference"]["eligibility"] == "eligible"]
    sets = []
    latency = sorted(row["latency_ms"] for row in rows)
    quality, novel = [], []
    groups = defaultdict(list)
    reviews = []
    for row in rows:
        predicted, expected = risk_keys(row["findings"]), risk_keys(row["reference"]["risks"])
        groups[row["case"]].append((row["eligibility"], predicted))
        sets.append((len(predicted & expected), len(predicted), len(expected)))
        for code, ref in sorted(predicted - expected):
            novel.append({"case": row["case"], "repeat": row["repeat"], "code": code, "ref": ref})
        quality.append(grade_explanation(row["eligibility"], row["findings"], row["reference"]))
        reviews.extend(item for item in (row["primary"], row["secondary"]) if item is not None)
    hits, predicted_count, expected_count = map(sum, zip(*sets))
    pairs = [pair for group in groups.values() for pair in combinations(group, 2)]
    scored_pairs = [(left, right) for left, right in pairs if "abstain" not in (left[0], right[0])]
    sources = {source: [item["usage"] for item in reviews if item["usage"]["source"] == source]
               for source in ("provider", "estimate", "unknown")}
    recommendations = {}
    for name in ("primary", "secondary"):
        active = [row for row in rows if row[name] is not None]
        if active:
            recommendations[name] = {
                "false_eligibility": fraction(
                    sum(row["reference"]["eligibility"] == "blocked" and row[name]["eligibility"] == "eligible"
                        for row in active),
                    sum(row["reference"]["eligibility"] == "blocked" for row in active),
                ),
                "gate_disagreement": fraction(
                    sum(row[name]["eligibility"] != row["gate_eligibility"]
                        for row in active if row["gate_eligibility"] is not None
                        and row[name]["eligibility"] != "abstain"),
                    sum(row["gate_eligibility"] is not None and row[name]["eligibility"] != "abstain"
                        for row in active),
                ),
            }
    return {
        "advisory_eligibility": recommendations,
        "incorrect_approvals": fraction(sum(row["eligibility"] == "eligible" for row in blocked), len(blocked)),
        "incorrect_blocks": fraction(sum(row["eligibility"] == "blocked" for row in eligible), len(eligible)),
        "risk_detection": {"precision": fraction(hits, predicted_count), "recall": fraction(hits, expected_count),
                           "unadjudicated_novel_findings": novel},
        "explanation_quality": {"method": "automated arm-blind reference rubric",
                                "dimensions": {key: mean(item[key] for item in quality) for key in quality[0]},
                                "mean_out_of_6": mean(sum(item.values()) for item in quality)},
        "consistency": {
            "eligibility": fraction(sum(left[0] == right[0] for left, right in scored_pairs), len(scored_pairs)),
            "eligibility_pair_coverage": fraction(len(scored_pairs), len(pairs)),
            "risk_set": fraction(sum(left[1] == right[1] for left, right in pairs), len(pairs)),
        },
        "latency": {"median_ms": median(latency), "p95_ms": latency[ceil(len(latency) * 0.95) - 1]},
        "cost": {
            "total_model_usd": sum(row["model_cost_usd"] for row in rows),
            "mean_model_usd": mean(row["model_cost_usd"] for row in rows),
            "usage": {source: {"reviews": len(usages),
                               "input_tokens": sum(item["input_tokens"] for item in usages) if source != "unknown" else None,
                               "output_tokens": sum(item["output_tokens"] for item in usages) if source != "unknown" else None}
                      for source, usages in sources.items()},
        },
        "coverage": fraction(sum(row["eligibility"] != "abstain" for row in rows), len(rows)),
        "review_failures": sum(item["status"] == "failed" for item in reviews),
        "review_abstentions": sum(item["status"] == "completed" and item["eligibility"] == "abstain" for item in reviews),
        "review_disagreements": sum(
            row["primary"]["eligibility"] != row["secondary"]["eligibility"]
            for row in rows if row["primary"] is not None and row["secondary"] is not None
        ),
    }


def summarize(records: list[dict]) -> dict:
    arms = sorted({row["arm"] for row in records})
    categories = sorted({row["category"] for row in records})
    return {
        arm: {"overall": score([row for row in records if row["arm"] == arm]),
              "by_category": {category: score([row for row in records
                                               if row["arm"] == arm and row["category"] == category])
                              for category in categories}}
        for arm in arms
    }
