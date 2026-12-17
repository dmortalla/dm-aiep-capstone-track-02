output "api_url" {
  description = "API service URL (IAM-only)."
  value       = google_cloud_run_v2_service.api.uri
}

output "ui_url" {
  description = "UI service URL (IAM-only)."
  value       = google_cloud_run_v2_service.ui.uri
}

output "artifact_registry_repository" {
  description = "Repository path for the digest-pinned images."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.track2.repository_id}"
}

output "service_accounts" {
  description = "Runtime service accounts (no keys exist)."
  value = {
    api = google_service_account.api.email
    ui  = google_service_account.ui.email
  }
}
