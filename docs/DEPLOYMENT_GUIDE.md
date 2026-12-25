# Deployment guide (DEP-05, CR-D4)

**Deterministic milestone. Not live-verified. Not deployed. Not production-ready.**

This guide describes the GCP reference deployment of the **deterministic** platform. **Every cloud command below is marked NOT EXECUTED (no E5).** The only steps run so far are the local ones in section 4. The reference runs the local profile with fixture identities, so it must be reachable only by IAM-authenticated callers; it is not enterprise authentication and not a production design.

## 1. Prerequisites

- A GCP project you own and a billing account (the free allowances of Cloud Run, Artifact Registry, Secret Manager and Cloud Logging are not a guarantee of zero cost; check current pricing, set a budget alert, and remember alerts do not cap spend).
- Terraform 1.9 or newer and Docker, installed locally. The `gcloud` CLI authenticated **by you**; never place credentials in this repository.
- The owner's written approval for this deployment (DEP-06). No cloud resource is created without it.
- Pinned local inputs: `uv.lock` unchanged, the digest-pinned base image in the `Dockerfile`.

## 2. Configuration

Server configuration is environment only (names in `.env.example`; no values in code):

| Variable | Meaning |
|---|---|
| `TRACK2_MODE` | must be `deterministic` (any other value is refused by `track2.serve`) |
| `PORT` | listening port (Cloud Run sets 8080) |
| `TRACK2_BIND_ALL` | `1` to bind all interfaces; requires the next variable |
| `TRACK2_ACK_FIXTURE_IDENTITIES` | `1`: operator statement that the platform admits only IAM-authenticated callers |
| `TRACK2_DATA_DIR` | writable ephemeral directory (default `/data` in the image) |
| `TRACK2_API_URL`, `TRACK2_API_AUDIENCE` | UI settings: the API service URL (HTTPS) and the token audience |

Terraform inputs are in `infra/terraform/terraform.tfvars.example` (placeholders only). The image references must be digest pinned.

## 3. Secrets setup

The deterministic reference needs no real secret: the approval MAC key and flow tokens are synthetic and generated per process. Terraform creates one Secret Manager **secret shell** (`track2-approval-mac-key`) with per-secret access for the API service account; **no secret value is stored in code or state**, and the application does not read it today (see PR-15). Never add a Vertex AI or Power Automate credential to this reference: live mode is refused by the entrypoint.

## 4. Local verification (EXECUTED locally by the Builder)

```powershell
docker build --target api -t track2-api:s14 .
docker build --target ui -t track2-ui:s14 .
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe scripts\release_gates.py --run-containers
```

The gate runner builds both targets, checks the non-root user, scans the layers for secrets, and scans vulnerabilities with a digest-pinned Trivy image. Local smoke run (API in one container; UI sharing its network namespace so the client's loopback rule holds):

```powershell
docker run -d --rm --name t2api -p 18765:8765 -p 18501:8080 -e PORT=8765 -e TRACK2_BIND_ALL=1 -e TRACK2_ACK_FIXTURE_IDENTITIES=1 track2-api:s14
docker run -d --rm --name t2ui --network container:t2api -e TRACK2_API_URL=http://127.0.0.1:8765 track2-ui:s14
```

## 5. Deploy (NOT EXECUTED (no E5))

Order matters because the repository must exist before images are pushed. Replace placeholders; every step needs your authentication.

```powershell
# NOT EXECUTED (no E5): create only the registry and enable APIs first.
terraform -chdir=infra/terraform init
terraform -chdir=infra/terraform apply -target=google_project_service.enabled -target=google_artifact_registry_repository.track2
# NOT EXECUTED (no E5): authenticate Docker to the registry, tag, push, record digests.
gcloud auth configure-docker REGION-docker.pkg.dev
docker tag track2-api:s14 REGION-docker.pkg.dev/PROJECT/track2/track2-api:s14
docker push REGION-docker.pkg.dev/PROJECT/track2/track2-api:s14
# NOT EXECUTED (no E5): plan and apply with digest-pinned image references in terraform.tfvars.
terraform -chdir=infra/terraform plan
terraform -chdir=infra/terraform apply
```

Grant yourself `operator_members` access, then open the UI through authenticated access only (`gcloud run services proxy track2-ui`). Do not add `allUsers` or `allAuthenticatedUsers` at any point.

**E5 evidence to capture if you run this (NOT EXECUTED):** project ID, service names, revision names, image digests, deployment timestamps from Cloud Audit Logs, request log entry IDs and provider-recorded latencies for the SLO window, the commit hash, the exact commands, the date and the operator.

## 6. Rollback (NOT EXECUTED (no E5))

Deploy the previous digest by setting the earlier image references in `terraform.tfvars` and applying; or route traffic to the earlier revision with `gcloud run services update-traffic`. State is ephemeral by design, so there is nothing to restore.

## 7. Teardown (NOT EXECUTED (no E5))

```powershell
terraform -chdir=infra/terraform destroy
```

Then delete any pushed images, the budget, and the project if it was created for this purpose. Confirm in the console that no Cloud Run service, secret or repository remains.

## 8. Streamlit Community Cloud public demonstration (NOT EXECUTED)

**Deterministic demonstration only. Not live-verified. Not production-ready.** This is a second, separate hosting profile. It does not change the GCP reference above. It has been run locally only; it has **not** been deployed to or verified on Community Cloud.

### 8.1 How it runs

`cloud/streamlit_app.py` runs the same `ui/app.py` in one process. Each visitor session gets its own deterministic runtime (SQLite files in a private temporary directory, fresh synthetic secrets). The typed client calls that runtime's WSGI API in process, so no port, backend service, database, key, or secret is needed. Identities are simulated: choosing one is not authentication.

| Bound | Value (`src/track2/hosted_demo.py`) |
|---|---|
| Concurrent sessions | 20; at capacity only a session idle for 2 minutes or more is displaced |
| Idle and maximum session age | 20 minutes and 2 hours |
| Submissions | the 5 reviewed synthetic incidents, each once per session; no free text |
| API rate limit | unchanged: 60 requests per identity per 60 seconds |

### 8.2 Deployment settings

| Setting | Value |
|---|---|
| Repository | `dmortalla/dm-aiep-capstone-track-02` |
| Branch | `main` |
| Main file path | `cloud/streamlit_app.py` |
| Python version (Advanced settings) | **3.14** (required: the code uses 3.14-only syntax) |
| Dependencies | `cloud/requirements.txt` (hash-pinned export of `uv.lock`; a file beside the entry point takes precedence over the root `uv.lock`) |
| Configuration | `.streamlit/config.toml` at the repository root |
| Secrets | none; leave empty and do not set `TRACK2_MODE` |

### 8.3 Human actions, in order

1. Accept or reject the open Pillow advisory CVE-2026-137940 (the [upstream advisory](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9) now lists 13.1.0 as patched, but on 2026-12-25 PyPI had no 13.1.0 release, so this candidate still pins affected 13.0.0 and CI still ignores this one finding; upstream rates it Low, [OSV](https://osv.dev/vulnerability/GHSA-rr9w-vmjp-9cg9) 5.7 Medium) for **public** exposure. Upgrade instead if a release is available by then. The earlier acceptance ended with the STEP 166 teardown. Do not deploy without a new decision.
2. Review, commit, and push the candidate to `main`. Every later push to `main` redeploys the app.
3. Sign in at `https://share.streamlit.io` with GitHub, choose **Create app**, and enter the settings above (a private repository needs the extra GitHub access Streamlit requests).
4. In **Advanced settings** select Python 3.14, leave Secrets empty, then **Deploy**.
5. In the build log confirm Python 3.14 and that dependencies came from `cloud/requirements.txt`.
6. Set the app's sharing to public if recruiters should reach it without an invitation.

### 8.4 Hosted verification (still outstanding)

In the hosted app: submit an incident; as vera confirm the 403 refusal; as avery approve and reach VERIFIED; read Verification, Timeline, and Audit; open a second private window and confirm it starts empty; use **Reset my session**; check a phone-width screen; confirm no developer menu items appear to a signed-out visitor. Record the URL, commit, date, and screenshots.

To remove the demonstration, delete the app in the Community Cloud workspace.

### 8.5 Local equivalent

```powershell
.\.venv\Scripts\python.exe -m streamlit run cloud/streamlit_app.py --server.address 127.0.0.1
```
