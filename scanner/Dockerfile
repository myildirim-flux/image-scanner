# DevSecOps Scanner Container
# Includes Trivy, Gitleaks, Semgrep, and Python for security scanning

FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    git \
    docker.io \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy (latest version)
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Install Gitleaks 8.18.1
RUN curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/v8.18.1/gitleaks_8.18.1_linux_x64.tar.gz \
    | tar -xz -C /usr/local/bin gitleaks

# Install Semgrep
RUN pip install --no-cache-dir semgrep

# Set working directory
WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY tools/ tools/
COPY report/ report/
COPY scan.py storage.py email_sender.py ./

# Create non-root user (but keep docker access for scanning)
RUN useradd -m -u 1000 scanner && \
    usermod -aG docker scanner || true

# Switch to non-root user
USER scanner

# Entry point
ENTRYPOINT ["python", "scan.py"]
