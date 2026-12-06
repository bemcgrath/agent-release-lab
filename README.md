# Agent Release Lab

An open-source research project for evaluating how organizations govern and approve AI agent releases. The planned AI Release Approval Agent reviews fictional release candidates, checks supporting evidence, flags risks and recommends release readiness.

AI evaluates and recommends. Deterministic controls enforce. Authorized humans retain accountability.

## Implemented

- An installable Python 3.12 package with a local FastAPI service exposing `GET /health`.
- Automated Python validation on Windows and Linux.
- Architecture and governance contracts, a research plan, and 22 labeled synthetic scenarios used by governance tests and comparative experiments.
- Python interfaces for strict manifest and evaluation suite registration, evidence binding and integrity checks, and classified release comparisons. The [release manifest contract](docs/RELEASE_MANIFEST.md) documents the interfaces.
- Local HTTP endpoints for the registries, release comparison, and evidence verification. See the [HTTP API](docs/API.md) for requests, responses, and database configuration.
- Deterministic eligibility over the registered evidence inventory, authorized baselines, scoped human decisions with transactional reassessment and audit history, and single-use local deployment grants against `local-simulator`. See the [Governance API](docs/GOVERNANCE_API.md) for local setup and the distinction between historical approval and deployment.
- A local dashboard and independently recorded AI advisory reviews. The Ledger Finch demo runs with a deterministic fake provider and no API credentials. See the [advisory reviewer and dashboard guide](docs/ADVISORY_REVIEW.md).
- An offline [Phase 4 comparative experiment](docs/COMPARATIVE_EXPERIMENTS.md) runner comparing four release-review arms across all 22 synthetic cases with local reviewers and blinded grading packets.

## Open work

The [roadmap](docs/ROADMAP.md) and [decisions log](docs/DECISIONS.md) track prerequisites for shared deployment and external-model studies, including central identity, key rotation, tamper-evident audit storage, and held-out calibration.

## Run locally on Windows

The tested Windows setup uses Python 3.12.10 with both the Git checkout and its virtual environment in a local folder outside OneDrive. Open PowerShell at the root of that checkout and confirm that `python --version` reports Python 3.12.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m compileall -q src tests
.\.venv\Scripts\python.exe -m uvicorn agent_release_lab.main:app
```

With the server running, open `http://127.0.0.1:8000/health` to check that it returns `{"status":"ok"}`. Press Ctrl+C in PowerShell to stop the server. Runtime needs no API credentials.

Open `http://127.0.0.1:8000/` for the interactive Ledger Finch demonstration. Connect with a local governance bearer credential to view scoped registry entries and record human decisions.

## Project documents

- [Product requirements](docs/PRODUCT_REQUIREMENTS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Release manifest](docs/RELEASE_MANIFEST.md)
- [HTTP API](docs/API.md)
- [Governance policy](docs/GOVERNANCE_POLICY.md)
- [Governance API](docs/GOVERNANCE_API.md)
- [Advisory reviewer and dashboard](docs/ADVISORY_REVIEW.md)
- [Comparative experiments](docs/COMPARATIVE_EXPERIMENTS.md)
- [Evaluation strategy](docs/EVALUATION_STRATEGY.md)
- [Security model](docs/SECURITY_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [Decisions](docs/DECISIONS.md)

## License

Agent Release Lab is licensed under the [Apache License 2.0](LICENSE).
