# S14 security review

**Deterministic milestone. Not live-verified. Not deployed. Not production-ready.**

Builder-authored review of the S14-C1 candidate against `docs/DEFINITION_OF_DONE.md` item 8 (no Critical or High finding open unless the owner accepts the risk in writing). It is not itself an independent review; the independent Reviewer (Step 149.1) repeated and extended it, its corrections are incorporated, and the owner accepted S14-C1 on 2026-12-17 as a qualified deterministic milestone. F-03 (High) stays open outside the IAM-only reference and keeps the full class out of reach.

## 1. Authorization boundary held

During S14-C1 there were no cloud actions, no GCP provisioning, no registry publication, no Terraform apply or credentialed plan, no live provider call, no credential access, no paid consumption and no Git mutation. Local Docker builds, a pinned Trivy scan, local Terraform provider download, and `terraform fmt` and `validate` were the only network-using actions, each owner-approved (HD-S14-3).

## 2. Accepted invariants rechecked

Application-owned state, authorization, tenant isolation, strict human approval (compensation included), untrusted model, retrieval, tool and callback data, bounded agents, provider SDKs only in `adapters/live/`, adapter choice only in the composition root: re-run through the full regression and the suite (SCN-01 to SCN-08, adversarial gate with UNAPPROVED_ACTIONS=0 and two negative controls). No story-level control was weakened; no threshold or scenario was removed.

## 3. New attack surface

| Surface | Controls (all tested) |
|---|---|
| `track2.serve` | deterministic mode only (any other mode exits 2 before composing); loopback by default; non-loopback bind needs two explicit opt-ins; `/healthz` returns a fixed body; no request-line logging; SIGTERM and SIGINT stop cleanly |
| Gateway header in the client | one allowed header name only; fixed metadata host; no proxy; bounded read and time; cached for 45 minutes; the token is absent from errors and `repr`; a forged gateway header never produces an application identity |
| `Dockerfile` | base and uv pinned by digest; numeric non-root user 10001; no credential-named environment or build-argument entries; no `ADD`; build context excludes `.env`, evidence, history and caches; pip removed; layer scan clean |
| Terraform | two service accounts; no basic roles; no public principal (also refused by a variable validation); no keys; per-secret access; UI account may invoke only the API; scaling bounded to one instance; 12 mutants rejected by the policy script |

## 4. Findings

Severity is for the stated context. "Open" means not remediated in S14.

| ID | Severity | Finding | Status |
|---|---|---|---|
| F-01 | Low | Five live spans now pass both exception-recording flags as False. The tracer protocols and no-op tracers accept the optional keyword controls; span names, safe reason codes, exception propagation and budget/provider paths are unchanged. Five real-SDK canary cases exercise the affected operations; removing the flags must fail them. | Corrected in Step 149.1; reciprocal verification pending |
| F-02 | Low | The Streamlit server looks up its external address at startup, a third-party request the application does not control. Container egress is not locked down in the reference. | Open, disclosed |
| F-03 | **High** (for any use beyond a locked-down reference) | Local fixture identities have public-knowledge bearer tokens and are not authentication. The only mitigation in the reference is IAM-only ingress. No real identity provider exists. | Open; prevents the full class |
| F-04 | Medium | Single-threaded WSGI server and per-process rate limiter: easy to saturate; limiter state is per instance. | Open, disclosed |
| F-05 | Medium | State is ephemeral SQLite on one instance; data is lost on restart; no backup. | Open, disclosed |
| F-06 | Low | The image build upgrades two Debian packages (`passwd`, `login.defs`) at build time, so the result is not bit-for-bit reproducible. The base image and uv are digest pinned and dependencies come from `uv.lock`. | Accepted trade-off |
| F-07 | Low | The offset clock keeps fixture tokens valid for about eleven hours after process start; a longer-lived container instance loses access until it restarts. | Open, disclosed |
| F-08 | Info | Two S10 tests are timing-sensitive and unchanged. Separately, an S13 AppTest 30 s timeout (`tests/test_s13_ui.py::test_banner_views_and_no_mode_control`) occurred once in the final complete regression (2332 collected, 2331 passed, 1 failed, exit 1) and the isolated S13 UI suite passed (12 tests); host load is probable, not a proven root cause. | Carried; criterion 8 and G2 QUALIFIED_ACCEPTED by explicit human authorization |
| F-09 | Info | An interrupted fixture generation leaves a partial directory that later `--replace` refuses without deleting; manual cleanup is required. No private key is written (tested). | Accepted, tested |
| F-10 | Info | The assumption that Cloud Run reads the platform token from `X-Serverless-Authorization` and leaves `Authorization` to the application is from general knowledge of the platform and was not verified against a real deployment (no E5). | Unverified |

No Critical finding is open. F-03 is High and open, so the full class is not claimed.

## 5. Residual closures

- **Orchestrator exception telemetry.** The `agent.step` span now sets `record_exception=False` and `set_status_on_exception=False` like every other span the S07 to S12 code starts. Tests: an AST rule over all of `src/track2` with an empty exception allowlist; a real SDK canary test where an exception escapes the span tail; a positive control proving the scanner detects the default-flag leak. Reintroducing the defect fails two tests.
- **R3.** The authenticated Step 138 closeout defines R3 as `TRANSPORT_CALL_CAP_NATIVE_REGRESSION_GAP`, with the Step 137.2 reciprocal showing that the real transport accepting a substitute call cap was not detected natively. Native tests now require the real transport to refuse a substitute cap and a cap subclass, and accept only the process cap. Removing the guard fails the test.
- **R5.** A test makes the evidence target appear after the pre-check and before the write and requires refusal without overwrite. Changing exclusive create to overwrite fails the test.
- **Symlink and reparse points.** Monkeypatched probes cover a symlinked directory, a symlinked entry and a Windows reparse-point entry (nothing deleted); a real-symlink test runs where the host can create symlinks (hosted Linux CI) and records the capability limit otherwise, without skipping.
- **Interrupted fixture replacement.** An interrupted generation leaves a partial directory with no private key; `--replace` refuses it and leaves it untouched.

## 6. Step 149.1 independent correction

The Reviewer corrected F-01 in the three explicitly authorized modules. The optional tracer keyword controls default to the SDK defaults for callers that do not specify them; every application span explicitly disables exception events and exception status descriptions. Existing no-argument use remains valid; injected tracers must support the two OpenTelemetry keyword controls. No provider, authorization, reservation, retry or safe-reason logic changed. Protected S10 tests remain untouched.

F-02 was assessed against ADR-009 and the S14 contract: deterministic mode forbids provider calls, and E3 tests forbid non-loopback traffic; the contract does not impose full container egress isolation. Installed Streamlit startup code calls its external-address lookup when bound to a wildcard address in headless mode. That lookup uses a fixed external IP service and does not include application payload or credentials. It remains a disclosed Low privacy/egress limitation, not a demonstrated violation of the approved deterministic provider boundary. Local E3 demonstrations must still block non-loopback sockets. No claim of general network isolation is made for the containers.

F-03 remains High outside the IAM-only deterministic reference; it prevents the full release class. F-10 remains an unverified deployment assumption pending E5. Hosted real-symlink, font and CI qualifications are retained. Step 149.1 evidence and final candidate identity are in the external Reviewer report; reciprocal Builder verification (Steps 149.2 and 149.3) is complete and the owner accepted the milestone. The cached vulnerability database qualification is retained.
