# Two Cloud Run services (API and UI), each with its own least-privilege
# service account. Both are IAM-only: no public invoker exists. The platform
# admits only authenticated callers because the application accepts the local
# fixture identities (not production authentication).

locals {
  services = [
    "run.googleapis.com",
    "artifactregistry.googleapis.com",
    "secretmanager.googleapis.com",
    "logging.googleapis.com",
    "iam.googleapis.com",
  ]
}

resource "google_project_service" "enabled" {
  for_each           = toset(local.services)
  service            = each.value
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "track2" {
  location      = var.region
  repository_id = "track2"
  format        = "DOCKER"
  description   = "Track 2 reference images (deterministic)."

  depends_on = [google_project_service.enabled]
}

resource "google_service_account" "api" {
  account_id   = "track2-api-sa"
  display_name = "Track 2 API runtime"

  depends_on = [google_project_service.enabled]
}

resource "google_service_account" "ui" {
  account_id   = "track2-ui-sa"
  display_name = "Track 2 UI runtime"

  depends_on = [google_project_service.enabled]
}

# Secret shells only: values are added out of band and never stored in code.
resource "google_secret_manager_secret" "approval_mac_key" {
  secret_id = "track2-approval-mac-key"

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled]
}

resource "google_secret_manager_secret_iam_member" "api_reads_approval_key" {
  secret_id = google_secret_manager_secret.approval_mac_key.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.api.email}"
}

resource "google_project_iam_member" "api_logs" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.api.email}"
}

resource "google_project_iam_member" "ui_logs" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.ui.email}"
}

resource "google_cloud_run_v2_service" "api" {
  name                = "track2-api"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    service_account                  = google_service_account.api.email
    max_instance_request_concurrency = 1
    timeout                          = "60s"

    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }

    containers {
      image = var.api_image

      ports {
        container_port = 8080
      }

      env {
        name  = "TRACK2_MODE"
        value = "deterministic"
      }
      env {
        name  = "TRACK2_BIND_ALL"
        value = "1"
      }
      env {
        name  = "TRACK2_ACK_FIXTURE_IDENTITIES"
        value = "1"
      }
      env {
        name  = "TRACK2_DATA_DIR"
        value = "/data"
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
      }
    }
  }

  depends_on = [google_project_service.enabled]
}

resource "google_cloud_run_v2_service" "ui" {
  name                = "track2-ui"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    service_account                  = google_service_account.ui.email
    max_instance_request_concurrency = 4
    timeout                          = "300s"

    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }

    containers {
      image = var.ui_image

      ports {
        container_port = 8080
      }

      env {
        name  = "TRACK2_API_URL"
        value = google_cloud_run_v2_service.api.uri
      }
      env {
        name  = "TRACK2_API_AUDIENCE"
        value = google_cloud_run_v2_service.api.uri
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
      }
    }
  }
}

# The UI service account may invoke only the API service.
resource "google_cloud_run_v2_service_iam_member" "ui_invokes_api" {
  name     = google_cloud_run_v2_service.api.name
  location = var.region
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ui.email}"
}

# Named operators may open the UI (authenticated access only).
resource "google_cloud_run_v2_service_iam_member" "operators_open_ui" {
  for_each = toset(var.operator_members)
  name     = google_cloud_run_v2_service.ui.name
  location = var.region
  role     = "roles/run.invoker"
  member   = each.value
}

resource "google_billing_budget" "guard" {
  count           = var.billing_account_id == "" ? 0 : 1
  billing_account = var.billing_account_id
  display_name    = "track2-reference-budget"

  amount {
    specified_amount {
      units = tostring(var.budget_amount)
    }
  }

  threshold_rules {
    threshold_percent = 0.5
  }
  threshold_rules {
    threshold_percent = 0.9
  }
  threshold_rules {
    threshold_percent = 1.0
  }
}
