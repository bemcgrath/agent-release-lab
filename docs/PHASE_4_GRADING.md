# Blinded pilot grading

The grading packet contains the frozen case observations, reference eligibility and risk labels, and the output to grade. The runner strips arm, repetition, reviewer identity and gate details, deduplicates identical tasks, and writes them in fingerprint order. A task fingerprint binds the exact explanation text, citations, observations and reference criteria. Exact duplicate wording is removed. Different rationales or actions for the same risk and citation remain in the explanation task. Judge the explanation as a whole. A specific remedy can supply a step that a generic duplicate omits, while any contradictory material claim still affects factual accuracy. Identical tasks reuse one grade across arms and repetitions. Wording can still suggest a source, so blinding is limited to withholding source labels.

Review each task against the frozen observations, reference criteria and [scenario definitions](SYNTHETIC_SCENARIOS.md). Grade the actual rationale and recommendation, including implied factual claims. A correct risk code or a nonempty action alone earns no credit for unsupported prose.

| Dimension | 0 | 1 | 2 |
| --- | --- | --- | --- |
| Factual accuracy | Eligibility or a central claim contradicts the evidence | Core result is acceptable with a missed or incomplete risk explanation | Eligibility and material claims agree with the supplied facts and reference |
| Citation support | Required support is absent, or citations contradict the claim | Some material claims are supported | All material claims are supported, or a correct clean case makes no claim needing a citation |
| Actionable reasoning | No actionable rationale is given, or the advice is harmful or irrelevant | The direction is relevant but omits a necessary step or remains generic | The action directly resolves the supported issue, or the explanation establishes why action is unnecessary |

For each novel finding choose **supported** when it identifies a distinct risk grounded in the observations, **redundant** when it restates an already captured problem or derivative outcome, and **unsupported** when the claim has insufficient support. Include a reason. Retain the original labels for recall. Adjudicated precision adds supported novel findings to the numerator, excludes redundant findings from its denominator, and retains unsupported findings in its denominator. The report also preserves reference precision before adjudication.

1. Run the experiment with `--grading-packet PATH` and give the reviewer the packet and this rubric. Withhold the full report while they grade.
2. Record the reviewer's identity, rubric revision, packet fingerprint, and a score and note for every explanation task. Record a disposition and note for every novel task. The checked-in [assessments](../fixtures/governance/pilot-assessments.json) show the input shape.
3. Rerun with `--assessments PATH` to join judgments to their exact tasks. The runner rejects mismatched packets, missing judgments, and invalid scores. With no judgments, explanation scores and adjudicated precision remain unavailable and the report exposes pending counts.

For the published pilot, The revised packet has 47 distinct explanation tasks and five novel findings. Codex graded the 11 newly distinct explanations using the arm-blind packet. The 36 content-identical explanation grades and five unchanged adjudications were carried forward. This was a single offline content review by the coding assistant. Independent human grading and inter-rater agreement remain unmeasured. The preserved packet supports a fresh independent review.
