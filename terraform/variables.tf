# Variables for DevSecOps Pipeline

variable "subscription_id" {
  description = "Azure Subscription ID"
  type        = string
}

variable "location" {
  description = "Azure region for resources"
  type        = string
  default     = "swedencentral"
  
  validation {
    condition     = contains(["swedencentral", "francecentral"], var.location)
    error_message = "Location must be either swedencentral or francecentral."
  }
}

variable "environment" {
  description = "Environment name"
  type        = string
  default     = "production"
}

variable "project_name" {
  description = "Project name prefix"
  type        = string
  default     = "devsecops"
}

variable "resource_group_name" {
  description = "Name of the resource group"
  type        = string
  default     = "devsecops-pipeline-rg"
}

variable "storage_account_name" {
  description = "Name of the storage account (must be globally unique, lowercase, no hyphens, 3-24 chars)"
  type        = string
  
  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.storage_account_name))
    error_message = "Storage account name must be 3-24 characters, lowercase letters and numbers only."
  }
}

variable "function_app_name" {
  description = "Name of the function app (must be globally unique)"
  type        = string
  
  validation {
    condition     = can(regex("^[a-z0-9-]{2,60}$", var.function_app_name))
    error_message = "Function app name must be 2-60 characters, lowercase letters, numbers, and hyphens only."
  }
}

variable "scanner_image" {
  description = "Docker image for the scanner container (from GitHub Container Registry)"
  type        = string
  default     = "ghcr.io/YOUR_USERNAME/devsecops-scanner:latest"
}

# ===== Azure OpenAI (Manual Setup Required) =====
variable "azure_openai_endpoint" {
  description = "Azure OpenAI endpoint URL (e.g., https://YOUR_RESOURCE.openai.azure.com/)"
  type        = string
  default     = ""
}

variable "azure_openai_key" {
  description = "Azure OpenAI API key"
  type        = string
  sensitive   = true
  default     = ""
}

variable "azure_openai_deployment" {
  description = "Azure OpenAI deployment/model name (e.g., gpt-5-mini)"
  type        = string
  default     = "gpt-5-mini"
}

# ===== Resend (Email Service) =====
variable "resend_api_key" {
  description = "Resend API key for email notifications"
  type        = string
  sensitive   = true
  default     = ""
}

variable "sender_email" {
  description = "Sender email address (must be from a verified domain in Resend, e.g. alerts@yourdomain.com)"
  type        = string
  default     = "onboarding@resend.dev"
}
