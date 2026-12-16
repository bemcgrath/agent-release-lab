# Trust and audit lab

This opt-in profile tests shared-use assumptions on one trusted machine. Use synthetic data, loopback and `local-simulator` only. The default Ledger Finch demo uses its own temporary registry. The tests below exercise the protected profile without provider calls.

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_shared_trust.py tests/test_checkpoints.py
```

## Set up a protected registry

Use a new database. Stop older binaries before migration. Back up any existing database and its original trust file separately. Activating this profile permanently disables anonymous registration in that database for this version of the application. It cannot prevent writes from pre-Phase-6 binaries or direct SQL. Earlier records do not gain proof of authenticated intake.

1. Start with the [governance configuration](GOVERNANCE_API.md#configure-local-identities-and-signing-keys). Set `AGENT_RELEASE_LAB_DB` and `AGENT_RELEASE_LAB_TRUST`. Add a top-level `shared` object. Its `producers` and `verifiers` maps must name exactly the identities in `producer_keys` and `runtime_keys` respectively. Each value is an explicit list of allowed agent IDs. An empty list denies access.
2. Assign each human a single permanent `actors[].id`. Keep that person's grants on the actor. Replace each legacy `token_digest` with a nonempty `credentials` array. Each entry has a unique `token_digest` and an `expires_at` timestamp with a UTC offset. Use separate random bearer values and store only their SHA-256 digests. See `config()` in [the synthetic tests](../tests/test_shared_trust.py) for a complete example. Never reuse fixture credentials.
3. Set `AGENT_RELEASE_LAB_TRUST_ARCHIVE` to an existing directory outside the checkout, restricted to the offline operator. Apply restrictive inherited Windows ACLs before use. The activation command creates a `<fingerprint>.trust-archive` file containing **secret signing keys and token digests**. Protect and back up this directory separately. Do not give the HTTP service access to the archive.
4. Run `python -m agent_release_lab.governance.trust activate` in the virtual environment, then start the server with the same database and active trust file. The operator command recomputes the fingerprint of an existing archive and requires it to match the requested trust fingerprint. Equivalent instants encoded with different UTC offsets can have different fingerprints. Missing archive configuration, archive conflicts or write failures stop activation. Direct in-process test fixtures manage their own history.

The operator verifies the human-to-ID mapping. The service verifies bearer possession and expiry. All credentials for one principal share grants and separation rules. The server rechecks the session and activated generation within protected transactions, including advisory persistence. Expiry stops use of that credential. Removing a grant or credential and activating the change invalidates pending work and unused grants even if another credential remains valid. Past decisions remain historical.

## Registration and signature checks

| Endpoint | Additional requirements in this profile |
| --- | --- |
| `POST /v1/manifests` | Bearer with submitter scope for the manifest agent |
| `POST /v1/suites` | Bearer with a policy administrator grant for at least one agent, since suites are global |
| `POST /v1/evidence` | Exactly one `X-Producer-Signature` header with the lowercase HMAC-SHA256 hex digest of `evidence_signature_payload(record)`. Use the producer key pinned by the active policy for the registered candidate. |
| `POST /v1/governance/evidence-reports` | Existing signed report or signed remediation link plus current producer scope |
| `POST /v1/governance/assessments` | Scoped submitter, verifier scope for the candidate and producer scope for every mandatory proof |

Register suites and the scoped manifest before policy activation. Configure ownership and baseline authority as usual. Upload evidence after activating the policy. A valid artifact digest alone cannot authenticate a producer. Upload authentication authorizes the exact record, including its artifact digest. Replaying an identical submission is idempotent. The upload does not create a permanent producer report. Provide a separate report or an inline proof for assessment. An omitted relevant run still blocks until verified or validly superseded.

Missing or invalid bearer credentials return 401. Insufficient scope and invalid upload signatures return 403. Stale server registration conflicts return 409. Invalid runtime claims and mandatory proofs block eligibility. Registry reads remain local and open. This profile does not provide data confidentiality or protection against a compromised host.

## Rollover and emergency revocation

For routine human rotation, configure overlapping expiring credentials for the same principal, then remove the old one. For planned signer rotation, prepare the new key and immutable policy revision with the replacement digest. Activate updated trust, restart, then activate the new policy. Each signer has one live key. A mismatch during cutover blocks verification.

For compromise, remove the key and its scope immediately, activate the change and restart. Do not wait for a replacement. Previously signed claims no longer verify under current authority. Obtain fresh runtime observations and producer proofs. Immutable old reports require an explicitly signed, later successful remediation run under the new pin or an audited policy change. Never reactivate a compromised archive. To investigate earlier decisions offline, match the archived `LocalTrust.fingerprint` to the audit event, use its policy revision and verify the preserved signatures against the historical keys. HMAC holders can also sign, so this does not establish nonrepudiation.

## Verify a historical upload

A new protected registration stores the original MAC in `governance_upload_proofs` in the same transaction as the evidence and its audit event. The event includes the proof digest, trust fingerprint and policy fingerprint. The raw MAC stays out of the audit log, public registry responses and assessment evidence. Restrict access to the database because this MAC can also authenticate an ordinary evidence report. Replaying registration cannot replace the original proof. Earlier records without a retained upload proof remain unverifiable by this method.

On an offline copy, verify the audit checkpoint covering the registration first. Using the `trust_fingerprint` from the `evidence_registered` event, load the matching archive and call the Python helper on the governance service for that copy.

```python
archived = LocalTrust.from_json((archive_dir / (fingerprint + ".trust-archive")).read_bytes())
verified = service.verify_historical_upload(evidence_id, archived)
```

The helper checks the stored record and artifact, producer scope, historical policy pin, original MAC and audit binding. Only a true result confirms historical upload authentication. This check neither activates the archive nor supplies mandatory assessment evidence.

## Independent audit witness

Use one separate custodian per registry. Give the custodian read access to the database and exclusive control over the latest checkpoint and a dedicated random **32-byte binary** key. Keep these outside SQLite and the repository. Use a different key per registry. The application never reads the witness key. Protect the latest checkpoint from replacement, deletion and rollback independently of the database operator.

Run the following in the activated virtual environment with paths supplied by the custodian. Initialize once after reviewing the first trust activation. Verify before and after each simulated release exercise and trust rotation. Inspect new events before advancing after each batch. Serialize witness operations and pause writes while reviewing and advancing.

```powershell
python -m agent_release_lab.governance.checkpoints init $db $checkpoint $keyFile
python -m agent_release_lab.governance.checkpoints verify $db $checkpoint $keyFile
python -m agent_release_lab.governance.checkpoints advance $db $checkpoint $keyFile
python -m agent_release_lab.governance.checkpoints verify $db $checkpoint $keyFile
```

The witness hashes all ordered event IDs, agent IDs, event names, actors, timestamps and exact stored detail bytes into a chain. A domain-separated MAC authenticates the checkpoint count and digest. Verification reads a consistent snapshot and checks the entire anchored prefix. Advance verifies the prior checkpoint before replacing it. Use the assessment ID to link actor decisions to policy, evidence fingerprints, trust generation and the deployment outcome.

- `verified` exits zero for a fully covered snapshot.
- `unverified_tail` exits nonzero and reports the last verified ID and count of newer events. Contents beyond that ID may have changed.
- `verification_failed` exits nonzero for missing, corrupt or inconsistent history or unavailable verification material. Stop the exercise, preserve both copies and investigate. Do not initialize a replacement to clear a failure.

Verification is an independent offline check. It does not automatically suspend the simulator during outages. Initial history and unanchored events need custodian review. The witness cannot detect rollback of both the checkpoint and the database together, prove that omitted events ever happened, or attest to unrelated database tables. No result grants deployment authority.
