# Terraform Outputs

output "resource_group_name" {
  description = "Name of the resource group"
  value       = azurerm_resource_group.main.name
}

output "storage_account_name" {
  description = "Name of the storage account"
  value       = azurerm_storage_account.main.name
}

output "storage_connection_string" {
  description = "Storage account connection string"
  value       = azurerm_storage_account.main.primary_connection_string
  sensitive   = true
}

output "function_app_name" {
  description = "Name of the function app"
  value       = azurerm_linux_function_app.main.name
}

output "function_app_url" {
  description = "Default hostname of the function app"
  value       = "https://${azurerm_linux_function_app.main.default_hostname}"
}

output "function_endpoint" {
  description = "Full endpoint URL for the scan trigger"
  value       = "https://${azurerm_linux_function_app.main.default_hostname}/api/scan_trigger"
}

output "function_app_identity_principal_id" {
  description = "Principal ID of the function app's managed identity"
  value       = azurerm_linux_function_app.main.identity[0].principal_id
}

output "blob_container_url" {
  description = "URL of the blob container for reports"
  value       = "https://${azurerm_storage_account.main.name}.blob.core.windows.net/scan-reports"
}
