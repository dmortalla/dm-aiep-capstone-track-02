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
