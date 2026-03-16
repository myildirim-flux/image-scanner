import os
import logging
import azure.functions as func
from azure.mgmt.containerinstance import ContainerInstanceManagementClient
from azure.identity import DefaultAzureCredential

def main(req: func.HttpRequest) -> func.HttpResponse:
    logging.info("Scan cleanup received request")
    
    # Handle CORS preflight
    if req.method == "OPTIONS":
        return func.HttpResponse(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "POST, OPTIONS",
                "Access-Control-Allow-Headers": "Content-Type"
            }
        )

    scan_id = req.params.get('scan_id')
    if not scan_id:
        try:
            req_body = req.get_json()
            scan_id = req_body.get('scan_id')
        except ValueError:
            pass

    if not scan_id:
        return func.HttpResponse(
             "Please pass a scan_id on the query string or in the request body",
             status_code=400,
             headers={"Access-Control-Allow-Origin": "*"}
        )
        
    try:
        credential = DefaultAzureCredential()
        subscription_id = os.environ.get("AZURE_SUBSCRIPTION_ID")
        resource_group = os.environ.get("RESOURCE_GROUP_NAME")
        
        if not subscription_id or not resource_group:
            return func.HttpResponse(
                "Missing configuration for cleanup (subscription or resource group)",
                status_code=500,
                headers={"Access-Control-Allow-Origin": "*"}
            )
        
        aci_client = ContainerInstanceManagementClient(credential, subscription_id)
        container_group_name = f"scanner-{scan_id}"
        
        # Async delete, returns immediately
        logging.info(f"Initiating delete for container group: {container_group_name}")
        aci_client.container_groups.begin_delete(resource_group, container_group_name)
        
        return func.HttpResponse(
            f"Cleanup initiated for {container_group_name}", 
            status_code=200,
            headers={"Access-Control-Allow-Origin": "*"}
        )
    except Exception as e:
        logging.error(f"Error cleaning up container {scan_id}: {e}")
        return func.HttpResponse(
            f"Error: {e}", 
            status_code=500,
            headers={"Access-Control-Allow-Origin": "*"}
        )
