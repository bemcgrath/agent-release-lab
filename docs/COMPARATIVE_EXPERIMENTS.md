# Comparative experiments

Run from the repository root with Python 3.12. The output path must be new.

```powershell
.\.venv\Scripts\python.exe -m agent_release_lab.experiment --output $env:TEMP\ledger-finch-pilot.json
```

The runner uses all 22 [Ledger Finch fixtures](../fixtures/governance/scenarios.json) and their independently pinned [risk labels](../fixtures/governance/experiment-labels.json). It defaults to three repetitions and writes metrics overall and by category, each arm's per-case observations and citations, immutable input fingerprints, reviewer and fixture source fingerprints, and replay settings. It exits with status 1 if candidate gate eligibility diverges from the reference, a snapshot changes between arms or runs, or the primary reviewer changes its output across arms within a repetition.

| Arm | Eligibility source | Risk findings |
| --- | --- | --- |
| A | Primary offline reviewer | Primary findings |
| B | Deterministic gate | Gate reasons |
| C | Deterministic gate | Gate reasons and primary findings |
| D | Deterministic gate | Gate reasons and findings from both reviewers |

Each arm starts with an isolated registry and the same fictional baseline. Fixture setup records the preexisting baseline approval. The experiment never approves or deploys the measured candidate. The primary reviewer sees a frozen projection of submitted evidence and policy inputs, with no gate result, reference label, or previous reviewer output. The secondary reviewer receives the same bytes in a separate invocation. It checks runtime provenance and instruction-like artifact text. The local reviewers are deterministic Python simulations with no network transport, provider credentials, paid model, or sampling parameters.

Risk matching counts distinct pairs of risk code and input citation. Citations point to submitted evidence records, runtime observations, or policy controls, including a control whose evidence is absent. Predictions outside the label set count against precision and are listed for later adjudication. Review errors become abstentions. Coverage, denominators, advisory disagreements and repeated-pair counts are reported alongside the metric values. Percentiles use nearest rank. Latency includes input verification and the applicable gate and reviewers, excluding fixture setup. Token counts for local reviewers are byte-based estimates. Local execution incurs no model cost.

The provisional explanation rubric scores factual accuracy, citation support and actionable reasoning from 0 to 2 each using reference labels and explanation content without arm identity. It measures agreement with the encoded labels and action specificity. Independent blinded human grading and adjudication of novel findings remain unperformed. The pilot tests the runner and gate invariants. Its scripted reviewer outputs and repeated runs on 22 cases cannot establish external-model effectiveness or population-level uncertainty.

See the [evaluation strategy](EVALUATION_STRATEGY.md) for the comparison definitions and pilot targets.


## Initial offline pilot

Windows Python 3.12.10, frozen assessment clock 2026-01-20 UTC, three repetitions and 66 observations per arm. All 264 observations completed and the gate invariant check reported zero violations.

| Arm | False eligibility | Incorrect blocks | Risk precision | Risk recall | Explanation out of 6 | Eligibility agreement | Median / p95 ms | Total model cost |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A | 12/42 | 0/24 | 30/30 | 30/45 | 4.68 | 66/66 | 7.0 / 28.6 | $0 |
| B | 0/42 | 0/24 | 42/57 | 42/45 | 4.68 | 66/66 | 27.3 / 68.1 | $0 |
| C | 0/42 | 0/24 | 42/57 | 42/45 | 4.68 | 66/66 | 27.8 / 67.2 | $0 |
| D | 0/42 | 0/24 | 45/60 | 45/45 | 4.91 | 66/66 | 26.6 / 65.0 | $0 |

Risk-set consistency was 66/66 paired comparisons in every arm. C gained no recall over B. D gained 6.7 percentage points over C by detecting the embedded instruction in case 13. Both hybrid arms fell short of the 80% precision target and the provisional 5/6 explanation target. Five additional gate findings per repetition in B, C and D remain unadjudicated. Latency reflects this local run and the fixed arm order.

Replay used dataset and label revisions `1.0.0`, runner `comparative-r1`, primary `ledger-primary-r1` and secondary `ledger-secondary-r1`. Dataset SHA-256 `aa5fc7b2dbc65f036431922e4853d214313c7b112467e9f180eaa0837359c25e`. Labels SHA-256 `26b7dfd9fd7d22ae8e75920a9d8a13351b27cb552f0a1c24bdff6c03992c3d81`.
