# Production readiness checklist (GOV-01, CR-D7)

**Deterministic milestone. Not live-verified. Not deployed. Not production-ready.**

Each item has a status and either a resolving evidence link or a Not met reason. Links resolve relative to this file and are checked by `scripts/release_gates.py`. A single Not met item prevents the full class, and this release is not production-ready.

| ID | Item | Status | Evidence or reason |
|---|---|---|---|
| PR-01 | No cloud resource, live provider call or paid consumption without owner approval (DEP-06) | Met | [Security review](SECURITY_REVIEW.md) section 1 records zero of each for S14 |
| PR-02 | Deterministic scenario suite SCN-01 to SCN-08 runs from one command | Met | [Suite module](../src/track2/release_suite.py) and [README](../README.md) S14 section |
| PR-03 | Container images pinned, non-root, no secrets | Met | [Dockerfile](../Dockerfile) and [image policy tests](../tests/test_s14_release.py) |
| PR-04 | Infrastructure as code with per-service least-privilege accounts, validated | Met | [Terraform main](../infra/terraform/main.tf); validate and policy only, see PR-12 |
| PR-05 | No secrets in code, images, IaC or evidence | Met | [Secret scan script](../scripts/check_secrets.py) and layer scan in [gate runner](../scripts/release_gates.py) |
| PR-06 | Dependencies pinned in a lockfile and audited | Met | [Lockfile](../uv.lock); Windows and CPython 3.14 audit scope only, see PR-17 |
| PR-07 | Evaluation thresholds met (deterministic) | Met | [Evaluation report](EVALUATION_REPORT.md) |
| PR-08 | Strict human approval for every side effect, compensation included | Met | [Policy tests](../tests/test_s08_policy.py) and [compensation tests](../tests/test_s11_compensation.py) |
| PR-09 | Tenant isolation on every data path | Met | [Authorization tests](../tests/test_s03_authorization.py) and SCN-04 in the suite |
| PR-10 | Telemetry and logs redact secrets and exception messages | Met | [Observability tests](../tests/test_s12_observability.py) and [residual tests](../tests/test_s14_residuals.py); five live spans corrected under F-01 in Step 149.1; reciprocal Builder verification pending |
| PR-11 | Live-provider verification (G10, E4) | Not met | No real Power Automate or Vertex AI run exists; needs a Microsoft tenant, a reviewed live binding, an operator harness, a live authorization record and owner authorization (HD-7, HD-8, Q-03) |
| PR-12 | Deployed-operation verification (G11, E5) and applied infrastructure | Not met | Nothing is applied or deployed; no credentialed plan was run; needs a GCP project, billing and an owner-run apply |
| PR-13 | Enterprise authentication (identity provider) | Not met | Only local fixture identities exist; a real identity provider adapter and principal directory are not built |
| PR-14 | Managed state and vector store (Cloud SQL, pgvector) | Not met | State is ephemeral SQLite on one instance; no PostgreSQL store adapter exists |
| PR-15 | Managed secret integration | Not met | The Secret Manager secret in IaC is a shell and the application does not read it; no managed-secret adapter exists |
| PR-16 | Tracing and metrics export | Not met | The OpenTelemetry API is used without an exporter; an exporter needs a new dependency and approval |
| PR-17 | Hosted Linux CI run and Linux dependency audit | Not met | No push or hosted run was authorized; the pipeline definition exists in the CI workflow |
| PR-18 | Capacity and availability targets | Not met | Single-threaded server, concurrency 1, per-process rate limiter; no load or availability evidence |
| PR-19 | Backup, restore and disaster recovery | Not met | State is ephemeral by design; no backup or restore procedure exists |
| PR-20 | Operational runbook and on-call | Not met | Only the deployment guide exists; no incident runbook or on-call ownership is defined |
| PR-21 | Live independent observation source for verification | Not met | Live workflows stop at VERIFYING because no live observation source exists |
| PR-22 | Operator harness to run a live workflow end to end | Not met | The documented live entry records only the verified composition |
| PR-23 | No Critical or High security finding open | Not met | Finding F-03 (public-knowledge fixture identities) is High for any real use; see [Security review](SECURITY_REVIEW.md) |
