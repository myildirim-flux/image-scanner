"""
Azure Blob Storage Operations
Upload reports and generate SAS URLs
"""
import os
import logging
from datetime import datetime, timedelta
from azure.storage.blob import BlobServiceClient, generate_blob_sas, BlobSasPermissions

logger = logging.getLogger(__name__)


def get_blob_service():
    """Get blob service client"""
    conn_string = os.environ.get("STORAGE_CONNECTION_STRING")
    return BlobServiceClient.from_connection_string(conn_string)


def upload_report(local_path: str, filename: str) -> str:
    """
    Upload PDF report to blob storage
    
    Args:
        local_path: Local file path
        filename: Target blob name
    
    Returns:
        Blob URL
    """
    blob_service = get_blob_service()
    container_client = blob_service.get_container_client("scan-reports")
    blob_client = container_client.get_blob_client(filename)
    
    with open(local_path, "rb") as f:
        blob_client.upload_blob(f, overwrite=True)
    
    logger.info(f"Uploaded report: {filename}")
    return blob_client.url


def generate_sas_url(filename: str) -> str:
    """
    Generate a SAS URL for downloading the report
    
    Args:
        filename: Blob name
    
    Returns:
        SAS URL with read access
    """
    account_name = os.environ.get("STORAGE_ACCOUNT_NAME")
    account_key = os.environ.get("STORAGE_ACCOUNT_KEY")
    
    # If no account key, try to get from connection string
    if not account_key:
        conn_string = os.environ.get("STORAGE_CONNECTION_STRING", "")
        for part in conn_string.split(";"):
            if part.startswith("AccountKey="):
                account_key = part.split("=", 1)[1]
                break
    
    expiry_days = int(os.environ.get("REPORT_EXPIRY_DAYS", "7"))
    
    sas_token = generate_blob_sas(
        account_name=account_name,
        container_name="scan-reports",
        blob_name=filename,
        account_key=account_key,
        permission=BlobSasPermissions(read=True),
        expiry=datetime.utcnow() + timedelta(days=expiry_days)
    )
    
    return f"https://{account_name}.blob.core.windows.net/scan-reports/{filename}?{sas_token}"
