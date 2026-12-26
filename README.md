# CAIG: Appliance Credential & Artifact Integrity Guardian

## Overview
CAIG is a production-grade SOC utility designed to audit edge appliances for critical vulnerabilities identified in the CISA KEV catalog. It focuses on the automated detection of hard-coded credentials and the validation of file-upload endpoints that lack proper authorization.

## Key Features
- **Credential Auditing**: Scans for known hard-coded accounts (e.g., Zyxel `zyfuser`).
- **Endpoint Validation**: Probes for insecure file-upload paths associated with Zoho ManageEngine vulnerabilities.
- **Multi-Protocol Support**: Support for HTTP/S and SSH-based credential validation.
- **Report Generation**: Produces SOC-ready JSON and Markdown reports for incident response.

## Installation
```bash
pip install -r requirements.txt
```

## Usage
```bash
# Run a scan against a target list
python src/cli.py scan --config config.yaml

# Run a specific check for Zyxel credentials
python src/cli.py check-zyxel --host 192.168.1.1
```