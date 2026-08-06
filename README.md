<!-- IMAGE SCANNER -->

<div align="center">

  # 🔒 Image Scanner

  ### *Container Security, Automated End-to-End*

  <p align="center">
    A fully automated <b>DevSecOps pipeline</b> that scans Docker images for vulnerabilities,<br/>
    leaked secrets, and code issues — then delivers an <b>AI-powered PDF report</b> straight to your inbox.<br/>
    Powered by Azure serverless infrastructure and provisioned entirely with Terraform.
  </p>

  <br/>

  <p align="center">
    <a href="https://github.com/myildirim-flux/image-scanner/actions/workflows/test.yml">
      <img src="https://github.com/myildirim-flux/image-scanner/actions/workflows/test.yml/badge.svg" alt="Test Suite"/>
    </a>
    <img src="https://img.shields.io/badge/Terraform-1.6+-844FBA?style=for-the-badge&logo=terraform&logoColor=white" alt="Terraform"/>
    <img src="https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
    <img src="https://img.shields.io/badge/Docker-Container-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker"/>
    <img src="https://img.shields.io/badge/Azure-Cloud-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Azure"/>
    <img src="https://img.shields.io/badge/GitHub_Actions-CI/CD-2088FF?style=for-the-badge&logo=githubactions&logoColor=white" alt="GitHub Actions"/>
    <a href="LICENSE">
      <img src="https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge&logo=opensourceinitiative&logoColor=white" alt="License"/>
    </a>
  </p>

  <p align="center">
    <a href="#features">Features</a> •
    <a href="#architecture">Architecture</a> •
    <a href="#tech-stack">Tech Stack</a> •
    <a href="#github-secrets-cicd">Secrets</a> •
    <a href="#skills-demonstrated">Skills</a> •
    <a href="#license">License</a>
  </p>

</div>

<br/>

---

<br/>

## ✨ Features
<a name="features"></a>

### 🔍 Multi-Tool Security Scanning
- **Trivy** — Comprehensive vulnerability scanning (CRITICAL, HIGH, MEDIUM) against the CVE database
- **Gitleaks** — Secret detection to catch leaked API keys, tokens, passwords, and credentials
- **Semgrep** — Static code analysis to identify code quality and security anti-patterns
- **Parallel Execution** — All three scanners run against the target Docker image in a single container

### 🤖 AI-Powered Reports
- **Executive Summary** — Azure OpenAI (GPT-5-mini) generates a human-readable risk assessment
- **Risk Level Classification** — Automatic severity rating based on scan findings
- **Actionable Recommendations** — AI-generated remediation steps tailored to discovered issues
- **Rule-Based Fallback** — Graceful degradation to deterministic summaries if OpenAI is unavailable

### 📄 PDF Report Generation
- **Professional Layout** — ReportLab-generated PDF with title, risk badge, and structured sections
- **Vulnerability Table** — Top 20 vulnerabilities with package, severity, and CVE details
- **Secrets & Code Analysis** — Summarized findings from Gitleaks and Semgrep scans
- **Persistent Storage** — Reports uploaded to Azure Blob Storage with time-limited SAS download URLs

### ⚡ Serverless API
- **Azure Function Trigger** — HTTP POST endpoint (`/api/scan`) accepts image name + email
- **Docker Hub Validation** — Server-side image verification against Docker Hub API with size limit (1 GB)
- **Smart Caching** — Checks Blob Storage for existing reports before spawning a new scan
- **Container Orchestration** — Dynamically spawns Azure Container Instances per scan

### 🌐 Frontend
- **Single-Page UI** — Cyberpunk/spectrum-themed submission form built with Tailwind CSS
- **Client-Side Validation** — Regex-based image name validation + Docker Hub API size check
- **Animated UX** — Radar scanner, energy conduit, and container vessel animations during scan progress
- **Nginx Reverse Proxy** — Static frontend with `/api/` proxy pass to the Azure Function backend

### 🏗️ Infrastructure as Code
- **Terraform Provisioning** — Full Azure resource stack defined declaratively
- **GitHub Actions CI/CD** — Three workflows: build scanner image, deploy function, deploy infrastructure
- **GHCR Registry** — Scanner Docker image built and pushed to GitHub Container Registry

### 📧 Email Delivery
- **Resend Integration** — Styled HTML emails with scan summary and PDF download link
- **At-a-Glance Summary** — Critical/high vulnerability count and secrets found, right in the email body

<br/>

---

<br/>

## 🏛️ Architecture
<a name="architecture"></a>

```
  👤 User ──▶ ⚡ Azure Function ──▶ 🐳 Azure Container Instance ──▶ 📄 PDF Report ──▶ 📧 Email
                  │                        │
                  ├─ Validate (Docker Hub)  ├─ 🔍 Trivy
                  └─ Cache (Blob Storage)   ├─ 🔑 Gitleaks
                                            ├─ 🧠 Semgrep
                                            └─ 🤖 Azure OpenAI
```

<br/>

**How It Works:**

1. **Submit** — User enters a Docker image name and email via the frontend or direct API call
2. **Validate** — Azure Function verifies the image exists on Docker Hub and is under the 1 GB size limit
3. **Cache Check** — Blob Storage is queried for an existing report to avoid redundant scans
4. **Scan** — If no cache hit, an Azure Container Instance is spawned with the scanner image
5. **Analyze** — Trivy, Gitleaks, and Semgrep each run against the target image
6. **Summarize** — Azure OpenAI generates an executive summary, risk level, and recommendations
7. **Report** — A professional PDF is generated with ReportLab and uploaded to Blob Storage
8. **Deliver** — The report download link is emailed to the user via Resend

<br/>

---

<br/>

## 🛠️ Tech Stack
<a name="tech-stack"></a>

<div align="center">

| Category | Technology |
|---|---|
| **Language** | Python 3.11 |
| **API Trigger** | Azure Functions |
| **Compute** | Azure Container Instances |
| **Storage** | Azure Blob Storage |
| **AI** | Azure OpenAI (GPT-5-mini) |
| **Security Scanners** | Trivy · Gitleaks 8.18 · Semgrep |
| **PDF Generation** | ReportLab |
| **Email** | Resend |
| **Frontend** | HTML · Tailwind CSS · Vanilla JS |
| **Web Server** | Nginx (Alpine) |
| **Infrastructure** | Terraform 1.6+ |
| **CI/CD** | GitHub Actions (3 workflows) |
| **Registry** | GitHub Container Registry (GHCR) |

</div>

<br/>

---

<br/>

## 🔑 GitHub Secrets (CI/CD)
<a name="github-secrets-cicd"></a>

The GitHub Actions workflows require the following repository secrets:

| Secret | Used By | Description |
|--------|---------|-------------|
| `AZURE_CREDENTIALS` | Deploy Function, Deploy Infra | Azure service principal JSON |
| `AZURE_SUBSCRIPTION_ID` | Deploy Infra | Azure subscription ID |
| `STORAGE_ACCOUNT_NAME` | Deploy Infra | Blob storage account name |
| `FUNCTION_APP_NAME` | Deploy Function, Deploy Infra | Azure Function App name |
| `AZURE_OPENAI_ENDPOINT` | Deploy Infra | OpenAI service endpoint URL |
| `AZURE_OPENAI_KEY` | Deploy Infra | OpenAI API key |
| `AZURE_OPENAI_DEPLOYMENT` | Deploy Infra | Model deployment name |
| `RESEND_API_KEY` | Deploy Infra | Resend email service API key |

<br/>

---

<br/>

## 💡 Skills Demonstrated
<a name="skills-demonstrated"></a>

<div align="center">

| Skill | Implementation |
|---|---|
| **Infrastructure as Code** | Terraform provisioning of all Azure resources |
| **Serverless Computing** | Azure Functions as HTTP API trigger (Consumption Plan) |
| **Container Orchestration** | Dockerized scanner with dynamic Azure Container Instances |
| **CI/CD Pipelines** | 3 GitHub Actions workflows (build, deploy, infrastructure) |
| **Security Tooling** | Trivy, Gitleaks, Semgrep integration and result parsing |
| **Cloud Architecture** | Azure Functions + ACI + Blob Storage + OpenAI |
| **AI Integration** | GPT-5-mini for executive summaries and recommendations |
| **Python Development** | API handler, scanner orchestration, PDF report generation |
| **API Design** | RESTful endpoint with validation, caching, and error handling |
| **Email Automation** | Styled HTML emails with Resend and secure download links |

</div>

<br/>

---

<br/>

## 📄 License
<a name="license"></a>

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

<br/>

---

<div align="center">

  **Built with 🔐 Security First**

</div>
