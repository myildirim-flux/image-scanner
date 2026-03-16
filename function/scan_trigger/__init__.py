"""
Scan Trigger Azure Function
HTTP POST endpoint to trigger security scans
Logs telemetry to Application Insights for security monitoring
"""
import os
import json
import logging
import hashlib
import uuid
import re
import requests
import resend
from datetime import datetime, timedelta

import azure.functions as func
from azure.storage.blob import BlobServiceClient, generate_blob_sas, BlobSasPermissions
from azure.mgmt.containerinstance import ContainerInstanceManagementClient
from azure.mgmt.containerinstance.models import (
    ContainerGroup, Container, ResourceRequests, ResourceRequirements,
    OperatingSystemTypes, ContainerGroupRestartPolicy, EnvironmentVariable
)
from azure.identity import DefaultAzureCredential

# Application Insights telemetry
from opencensus.ext.azure.log_exporter import AzureLogHandler
from opencensus.ext.azure import metrics_exporter
from opencensus.stats import aggregation as aggregation_module
from opencensus.stats import measure as measure_module
from opencensus.stats import stats as stats_module
from opencensus.stats import view as view_module
from opencensus.tags import tag_map as tag_map_module

# Configure logging with Application Insights
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Add Application Insights handler if connection string is available
app_insights_conn = os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING")
if app_insights_conn:
    logger.addHandler(AzureLogHandler(connection_string=app_insights_conn))
    logger.info("Application Insights logging enabled")
else:
    logger.warning("Application Insights not configured - set APPLICATIONINSIGHTS_CONNECTION_STRING")


def parse_docker_image(image: str) -> tuple[str, str, str]:
    """
    Parse a Docker image string into (registry, repository, tag).
    
    Supports formats:
    - nginx -> (docker.io, library/nginx, latest)
    - nginx:1.27 -> (docker.io, library/nginx, 1.27)
    - myuser/myimage -> (docker.io, myuser/myimage, latest)
    - myuser/myimage:v1 -> (docker.io, myuser/myimage, v1)
    """
    image = image.strip().lower()
    
    # Strip URL prefix if present
    image = re.sub(r'^(https?://)?(hub\.docker\.com/(r/|_/))?', '', image)
    
    # Split tag
    if ':' in image:
        repo, tag = image.rsplit(':', 1)
    else:
        repo, tag = image, 'latest'
    
    # Handle library images (no slash = official image)
    if '/' not in repo:
        repo = f'library/{repo}'
    
    return 'docker.io', repo, tag


def validate_docker_image(image: str) -> tuple[bool, str, str | None]:
    """
    Validate that a Docker image exists on Docker Hub and fetch its digest.
    Returns (is_valid, error_message, image_digest).
    """
    try:
        registry, repo, tag = parse_docker_image(image)
        logger.info(f"Validating image: {repo}:{tag}")
        
        # Docker Hub API v2 - check if tag exists
        url = f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}"
        
        response = requests.get(url, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            # Try to get the digest of the first suitable image architecture
            digest = None
            if "images" in data and len(data["images"]) > 0:
                digest = data["images"][0].get("digest")
            return True, "", digest
        elif response.status_code == 404:
            return False, f"Image '{repo}:{tag}' not found on Docker Hub", None
        else:
            logger.warning(f"Docker Hub API returned {response.status_code} for {repo}:{tag}")
            # Don't block on API errors, just log and continue
            return True, "", None
            
    except requests.exceptions.Timeout:
        logger.warning("Docker Hub API timeout, proceeding without validation")
        return True, "", None
    except requests.exceptions.RequestException as e:
        logger.warning(f"Docker Hub API error: {e}, proceeding without validation")
        return True, "", None
    except Exception as e:
        logger.error(f"Unexpected error validating image: {e}")
        return True, "", None


def get_image_size(repo: str, tag: str) -> int:
    """
    Get Docker image size from Docker Hub API.
    Returns size in MB, or 0 if unable to determine.
    """
    try:
        url = f"https://hub.docker.com/v2/repositories/{repo}/tags/{tag}"
        response = requests.get(url, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            size_bytes = data.get("full_size", 0)
            size_mb = size_bytes / (1024 * 1024)
            return int(size_mb)
        else:
            logger.warning(f"Could not get image size for {repo}:{tag}")
            return 0
    except Exception as e:
        logger.warning(f"Error getting image size: {e}")
        return 0


def log_telemetry(event_name: str, properties: dict):
    """Log custom telemetry event to Application Insights"""
    logger.info(f"[TELEMETRY] {event_name}", extra={'custom_dimensions': properties})


def main(req: func.HttpRequest) -> func.HttpResponse:
    """
    HTTP trigger to initiate a security scan
    
    Request body:
    {
        "image": "nginx:latest",
        "email": "user@example.com"
    }
    """
    logger.info("Scan trigger function received request")
    
    # Extract base URL for cleanup webhook
    from urllib.parse import urlparse
    parsed_url = urlparse(req.url)
    base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
    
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
    
    try:
        # Parse request
        req_body = req.get_json()
        image = req_body.get("image")
        email = req_body.get("email")
        
        if not image or not email:
            log_telemetry("ScanRequestFailed", {
                "error": "Missing parameters",
                "has_image": bool(image),
                "has_email": bool(email)
            })
            return func.HttpResponse(
                json.dumps({"error": "Missing 'image' or 'email' in request body"}),
                status_code=400,
                mimetype="application/json",
                headers={"Access-Control-Allow-Origin": "*"}
            )
            
        # Validate Docker image exists on Docker Hub
        is_valid, error_msg, image_digest = validate_docker_image(image)
        if not is_valid:
            logger.warning(f"Image validation failed: {error_msg}")
            log_telemetry("ValidationFailed", {
                "email": email,
                "image": image,
                "error": "Image not found",
                "details": error_msg
            })
            return func.HttpResponse(
                json.dumps({
                    "error": error_msg,
                    "details": "The specified Docker image could not be found on Docker Hub. Please check the image name and tag."
                }),
                status_code=400,
                mimetype="application/json",
                headers={"Access-Control-Allow-Origin": "*"}
            )
            
        # Normalize image name (adds docker.io and library/ if missing)
        registry, repo, tag = parse_docker_image(image)
        normalized_image = f"{repo}:{tag}"
            
        # Check image size (1GB limit)
        image_size_mb = get_image_size(repo, tag)
        if image_size_mb >= 1024:  # 1GB limit
            logger.warning(f"Image too large: {image_size_mb}MB")
            log_telemetry("ValidationFailed", {
                "email": email,
                "image": normalized_image,
                "error": "Image too large",
                "size_mb": image_size_mb,
                "limit_mb": 1024
            })
            return func.HttpResponse(
                json.dumps({
                    "error": "Image too large",
                    "details": f"Image size is {image_size_mb}MB. Maximum allowed size is 1024MB (1GB). Please choose a smaller image or use a minimal base image (e.g., Alpine-based).",
                    "size_mb": image_size_mb,
                    "limit_mb": 1024
                }),
                status_code=400,
                mimetype="application/json",
                headers={"Access-Control-Allow-Origin": "*"}
            )
            
        # Generate hash for caching using digest if available, else fallback to image name
        cache_key = image_digest if image_digest else normalized_image
        image_hash = hashlib.sha256(cache_key.encode()).hexdigest()[:12]
        report_filename = f"report_{image_hash}.pdf"
        scan_id = str(uuid.uuid4())[:8]
        
        # Check if report already exists (cache)
        storage_conn = os.environ.get("STORAGE_CONNECTION_STRING")
        blob_service = BlobServiceClient.from_connection_string(storage_conn)
        container_client = blob_service.get_container_client("scan-reports")
        blob_client = container_client.get_blob_client(report_filename)
        
        if blob_client.exists():
            logger.info(f"Report already exists for {image}, returning cached report")
            
            # Log cached scan
            log_telemetry("ScanCached", {
                "email": email,
                "image": normalized_image,
                "scan_id": scan_id,
                "size_mb": image_size_mb
            })
            
            # Generate SAS URL
            sas_url = generate_sas_url(blob_client, report_filename)
            
            # Send email with cached report
            send_cached_report_email(email, normalized_image, sas_url, blob_client=blob_client)
            
            return func.HttpResponse(
                json.dumps({
                    "status": "cached",
                    "message": "Report already exists",
                    "scan_id": scan_id,
                    "report_url": sas_url
                }),
                status_code=200,
                mimetype="application/json",
                headers={"Access-Control-Allow-Origin": "*"}
            )
        
        # Generate cleanup URL
        cleanup_url = f"{base_url}/api/scan_cleanup?scan_id={scan_id}"

        # Trigger ACI scanner with normalized image name
        trigger_scanner(scan_id, normalized_image, email, report_filename, cleanup_url)
        
        # Log successful scan initiation
        log_telemetry("ScanInitiated", {
            "email": email,
            "image": normalized_image,
            "scan_id": scan_id,
            "size_mb": image_size_mb
        })
        
        return func.HttpResponse(
            json.dumps({
                "status": "started",
                "message": "Scan initiated successfully",
                "scan_id": scan_id,
                "image": normalized_image,
                "email": email
            }),
            status_code=202,
            mimetype="application/json",
            headers={"Access-Control-Allow-Origin": "*"}
        )
        
    except Exception as e:
        logger.error(f"Error processing scan request: {e}")
        return func.HttpResponse(
            json.dumps({"error": str(e)}),
            status_code=500,
            mimetype="application/json",
            headers={"Access-Control-Allow-Origin": "*"}
        )


def generate_sas_url(blob_client, filename: str) -> str:
    """Generate a SAS URL for the report blob"""
    expiry_days = int(os.environ.get("REPORT_EXPIRY_DAYS", "7"))
    account_name = os.environ.get("STORAGE_ACCOUNT_NAME")
    account_key = os.environ.get("STORAGE_ACCOUNT_KEY")
    
    sas_token = generate_blob_sas(
        account_name=account_name,
        container_name="scan-reports",
        blob_name=filename,
        account_key=account_key,
        permission=BlobSasPermissions(read=True),
        expiry=datetime.utcnow() + timedelta(days=expiry_days)
    )
    
    return f"{blob_client.url}?{sas_token}"


def trigger_scanner(scan_id: str, image: str, email: str, report_filename: str, cleanup_url: str = None):
    """Trigger the scanner container on Azure Container Instances"""
    
    # Get Azure credentials
    credential = DefaultAzureCredential()
    subscription_id = os.environ.get("AZURE_SUBSCRIPTION_ID")
    resource_group = os.environ.get("RESOURCE_GROUP_NAME")
    location = os.environ.get("AZURE_LOCATION")
    
    # Create ACI client
    aci_client = ContainerInstanceManagementClient(credential, subscription_id)
    
    # Container configuration
    container = Container(
        name="scanner",
        image=os.environ.get("SCANNER_IMAGE"),
        resources=ResourceRequirements(
            requests=ResourceRequests(cpu=2.0, memory_in_gb=4.0)
        ),
        environment_variables=[
            EnvironmentVariable(name="SCAN_ID", value=scan_id),
            EnvironmentVariable(name="TARGET_IMAGE", value=image),
            EnvironmentVariable(name="EMAIL", value=email),
            EnvironmentVariable(name="REPORT_FILENAME", value=report_filename),
            EnvironmentVariable(name="STORAGE_CONNECTION_STRING", 
                              secure_value=os.environ.get("STORAGE_CONNECTION_STRING")),
            EnvironmentVariable(name="STORAGE_ACCOUNT_NAME",
                              value=os.environ.get("STORAGE_ACCOUNT_NAME")),
            EnvironmentVariable(name="STORAGE_ACCOUNT_KEY",
                              secure_value=os.environ.get("STORAGE_ACCOUNT_KEY")),
            EnvironmentVariable(name="AZURE_OPENAI_ENDPOINT", 
                              value=os.environ.get("AZURE_OPENAI_ENDPOINT")),
            EnvironmentVariable(name="AZURE_OPENAI_KEY", 
                              secure_value=os.environ.get("AZURE_OPENAI_KEY")),
            EnvironmentVariable(name="AZURE_OPENAI_DEPLOYMENT", 
                              value=os.environ.get("AZURE_OPENAI_DEPLOYMENT")),
            EnvironmentVariable(name="RESEND_API_KEY", 
                              secure_value=os.environ.get("RESEND_API_KEY")),
            EnvironmentVariable(name="SENDER_EMAIL", 
                              value=os.environ.get("SENDER_EMAIL", "onboarding@resend.dev")),
            EnvironmentVariable(name="REPORT_EXPIRY_DAYS", 
                              value=os.environ.get("REPORT_EXPIRY_DAYS", "7")),
        ]
    )
    
    # Add optional environment variables
    if cleanup_url:
        container.environment_variables.append(
            EnvironmentVariable(name="CLEANUP_URL", value=cleanup_url)
        )

    
    # Container group configuration
    container_group = ContainerGroup(
        location=location,
        containers=[container],
        os_type=OperatingSystemTypes.LINUX,
        restart_policy=ContainerGroupRestartPolicy.NEVER,
        tags={
            "ScanId": scan_id,
            "Image": image[:50]  # Truncate for tag limit
        }
    )
    
    # Create container group (async, returns immediately)
    container_group_name = f"scanner-{scan_id}"
    aci_client.container_groups.begin_create_or_update(
        resource_group,
        container_group_name,
        container_group
    )
    
    logger.info(f"Scanner container triggered: {container_group_name}")


def send_cached_report_email(email: str, image: str, report_url: str, blob_client=None):
    """Send email with cached report via Resend (with PDF attached)"""
    
    api_key = os.environ.get("RESEND_API_KEY")
    sender_email = os.environ.get("SENDER_EMAIL", "onboarding@resend.dev")
    
    if not api_key or "your" in api_key.lower():
        logger.warning("Resend API key not configured, skipping email")
        return
    
    resend.api_key = api_key
    
    html_content = f"""
    <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
        <h1 style="color: #333;">Image Scanner Report</h1>
        <p><strong>Image:</strong> {image}</p>
        <p>A scan report was previously generated for this image.</p>
        <p style="background-color: #e8f5e9; padding: 15px; border-radius: 5px; text-align: center;">
            \U0001f4ce <strong>The full PDF report is attached to this email.</strong>
        </p>
        <p style="color: #666; font-size: 12px; margin-top: 30px;">
            Powered by Image Scanner
        </p>
    </div>
    """
    
    try:
        email_params = {
            "from": sender_email,
            "to": [email],
            "subject": f"Image Scanner Report: {image}",
            "html": html_content
        }
        
        # Download PDF from blob and attach it
        if blob_client:
            try:
                pdf_data = blob_client.download_blob().readall()
                email_params["attachments"] = [{
                    "filename": f"security_report_{image.replace('/', '_').replace(':', '_')}.pdf",
                    "content": list(pdf_data)
                }]
                logger.info("Attached cached PDF report to email")
            except Exception as e:
                logger.warning(f"Could not download blob for attachment: {e}")
        
        resend.Emails.send(email_params)
        logger.info(f"Cached report email sent to {email}")
    except Exception as e:
        logger.error(f"Failed to send cached report email: {e}")
