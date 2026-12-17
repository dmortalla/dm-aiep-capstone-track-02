# Track 2 reference infrastructure (GCP). DETERMINISTIC REFERENCE ONLY.
# Not applied. Not deployed. Not production-ready. See docs/DEPLOYMENT_GUIDE.md.
terraform {
  required_version = ">= 1.9, < 2.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
