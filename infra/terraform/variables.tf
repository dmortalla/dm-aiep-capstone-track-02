variable "project_id" {
  description = "GCP project that will host the reference deployment (owner-supplied)."
  type        = string
}

variable "region" {
  description = "Region for every regional resource (owner-supplied)."
  type        = string
}

variable "api_image" {
  description = "API image reference pinned by digest: REGION-docker.pkg.dev/PROJECT/track2/track2-api@sha256:..."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.api_image))
    error_message = "The API image must be pinned by digest."
  }
}

variable "ui_image" {
  description = "UI image reference pinned by digest."
  type        = string

  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.ui_image))
    error_message = "The UI image must be pinned by digest."
  }
}

variable "operator_members" {
  description = "IAM members allowed to open the UI through authenticated access (user:, group:, or serviceAccount: only)."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for m in var.operator_members : can(regex("^(user|group|serviceAccount):[^ ]+$", m))])
    error_message = "Members must be user:, group:, or serviceAccount: principals; public principals are refused."
  }
}

variable "billing_account_id" {
  description = "Optional billing account ID. When set, a budget with alert thresholds is created (alerts notify; they do not cap spend)."
  type        = string
  default     = ""
}

variable "budget_amount" {
  description = "Budget amount in whole units of the billing account currency (used only with billing_account_id)."
  type        = number
  default     = 10
}
