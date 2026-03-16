# Terraform Configuration for DevSecOps Pipeline
# Provisions: Resource Group, Storage Account, Function App, Container Registry permissions

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

# ===== Resource Group =====
resource "azurerm_resource_group" "main" {
  name     = var.resource_group_name
  location = var.location

  tags = {
    Project     = "DevSecOps-Pipeline"
    Environment = var.environment
    ManagedBy   = "Terraform"
  }
}

# ===== Storage Account =====
resource "azurerm_storage_account" "main" {
  name                     = var.storage_account_name
  resource_group_name      = azurerm_resource_group.main.name
  location                 = azurerm_resource_group.main.location
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_2"
  
  blob_properties {
    cors_rule {
      allowed_headers    = ["*"]
      allowed_methods    = ["GET", "HEAD"]
      allowed_origins    = ["*"]
      exposed_headers    = ["*"]
      max_age_in_seconds = 3600
    }
  }

  tags = {
    Project = "DevSecOps-Pipeline"
  }
}

# Blob container for scan reports
resource "azurerm_storage_container" "reports" {
  name                  = "scan-reports"
  storage_account_name  = azurerm_storage_account.main.name
  container_access_type = "private"
}

# ===== Function App =====
resource "azurerm_service_plan" "main" {
  name                = "${var.project_name}-plan"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  os_type             = "Linux"
  sku_name            = "Y1" # Consumption plan (pay per execution)

  tags = {
    Project = "DevSecOps-Pipeline"
  }
}

resource "azurerm_linux_function_app" "main" {
  name                       = var.function_app_name
  resource_group_name        = azurerm_resource_group.main.name
  location                   = azurerm_resource_group.main.location
  service_plan_id            = azurerm_service_plan.main.id
  storage_account_name       = azurerm_storage_account.main.name
  storage_account_access_key = azurerm_storage_account.main.primary_access_key

  site_config {
    application_stack {
      python_version = "3.11"
    }
    
    cors {
      allowed_origins = ["*"]  # Adjust to your domain for production
    }
  }
  
  identity {
    type = "SystemAssigned"
  }

  app_settings = {
    "FUNCTIONS_WORKER_RUNTIME"       = "python"
    "AzureWebJobsFeatureFlags"       = "EnableWorkerIndexing"
    "STORAGE_CONNECTION_STRING"      = azurerm_storage_account.main.primary_connection_string
    "STORAGE_ACCOUNT_NAME"           = azurerm_storage_account.main.name
    "STORAGE_ACCOUNT_KEY"            = azurerm_storage_account.main.primary_access_key
    "AZURE_SUBSCRIPTION_ID"          = var.subscription_id
    "RESOURCE_GROUP_NAME"            = azurerm_resource_group.main.name
    "AZURE_LOCATION"                 = var.location
    "SCANNER_IMAGE"                  = var.scanner_image
    "AZURE_OPENAI_ENDPOINT"          = var.azure_openai_endpoint
    "AZURE_OPENAI_KEY"               = var.azure_openai_key
    "AZURE_OPENAI_DEPLOYMENT"        = var.azure_openai_deployment
    "RESEND_API_KEY"                 = var.resend_api_key
    "SENDER_EMAIL"                   = var.sender_email
    "REPORT_EXPIRY_DAYS"             = "7"
  }

  tags = {
    Project = "DevSecOps-Pipeline"
  }
}

# ===== Role Assignment for ACI =====
# Grant Function App's managed identity permission to create Container Instances
resource "azurerm_role_assignment" "aci_contributor" {
  scope                = azurerm_resource_group.main.id
  role_definition_name = "Contributor"
  principal_id         = azurerm_linux_function_app.main.identity[0].principal_id
}
