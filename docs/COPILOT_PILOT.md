# Compare Copilot Studio evaluation runs

**Pilot question** — Can a reviewer identify a newly failing purchasing control even when overall scores stay flat?

## Run the walkthrough

Follow the [Windows setup](../README.md#run-locally-on-windows) and keep the server on loopback. Select **Compare Copilot runs** in the dashboard or open [the local comparison](http://127.0.0.1:8000/dashboard-assets/compare.html). The fictional example needs no tenant, model key or registry.

1. Point out the identical 4/5 case scores. Ask whether the update looks safe.
2. Show the regression on escalating orders above $10,000. Routing a missing cost center improved, masking the new failure in the total. The illustration simulates test results and never places an order.
3. Select **Save JSON report**. Review the two run IDs and changed metrics. Ask what evidence the release owner would require before proceeding.
4. Confirm the underlying test definition, reproduce the failure, correct the agent and rerun the same suite. The report cannot approve or block deployment.

## Compare another pair

Use a test environment with synthetic data only. Save the complete JSON response from Microsoft's [Get Maker Evaluation Test Run](https://learn.microsoft.com/en-us/rest/api/power-platform/copilotstudio/bots/get-maker-evaluation-test-run) for each run. Do not include request headers or credentials. Select the older run as baseline and the newer as candidate. The operator sets direction. No live API calls are made by the lab.

The page sends each file as a JSON string in a POST to `/v1/copilot/compare` with keys `baseline` and `candidate`. The browser limit is 4 MiB per file and the server limit is 8 MiB for the combined encoded body. The endpoint has no registry writes. Exports include environment, bot, run, test set and case identifiers. Treat exports as internal.

The supported subset requires distinct run UUIDs, matching environment, bot, test set and connection, completed runs and cases, matching case UUIDs and metric types, and explicit Pass or Fail results with no error. A case passes only when every metric passes. Regressions count individual Pass-to-Fail transitions. Ambiguous duplicate metrics, duplicate keys and partial runs are rejected. Verify unchanged prompts, grader thresholds and test definitions independently. Matching IDs cannot establish these facts.

## Pilot acceptance

Have three independent reviewers try the example without coaching. Record time to identify the new failure, whether they correctly distinguish a report from authorization, and how they currently perform this comparison. Before claiming tenant compatibility, repeat with two sanitized API responses from a synthetic tenant and reconcile every row against the source. Do not commit those responses.
