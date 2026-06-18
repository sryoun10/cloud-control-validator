# Cloud Control Validator

A lightweight **Policy-as-Code API** for validating cloud resource configurations against a governance control library. Built with FastAPI and designed to support audit evidence generation, GRC sign-off workflows, and multi-cloud control coverage reporting.

---

## Overview

Cloud governance teams often face a gap between documented controls and runtime enforcement. This service bridges that gap by exposing a RESTful API that:

- Accepts a cloud resource configuration as structured JSON
- Evaluates applicable controls based on **platform** (GCP, Azure) and **resource type**
- Returns a structured **audit report** with pass/fail status per control, severity ratings, NFR references, and remediation guidance
- Surfaces an `audit_ready` flag — `true` only when zero CRITICAL or HIGH failures are present

Controls are defined in a human-readable YAML file (`controls/rules.yaml`), making the policy library easy to audit, version-control, and extend without touching application code.

---

## Control Domains

| Domain | Controls |
|---|---|
| Encryption | CMEK enforcement (Cloud KMS / Azure Key Vault) |
| Logging & Monitoring | Audit logging enabled, SIEM export validation |
| Network Security | Public access blocking, VPC SC perimeter, segmentation tags |
| IAM | Primitive role prohibition, MFA on privileged accounts |
| Data Governance | Classification labels, resource owner tags |
| Availability | Deletion protection on production databases |

Controls reference NFRs (Non-Functional Requirements) in the format `NFR-{DOMAIN}-{ID}`, mirroring real enterprise governance frameworks.

---

## Endpoints

### `POST /validate`
Submit a resource configuration for control evaluation.

**Request body:**
```json
{
  "resource_id": "my-project/audit-logs-bucket",
  "resource_type": "storage_bucket",
  "platform": "gcp",
  "environment": "production",
  "config": {
    "encryption": { "kms_key_name": "projects/my-project/locations/us/keyRings/kr/cryptoKeys/ck" },
    "logging": { "enabled": true },
    "access_control": { "public_access": false },
    "network": {
      "segmentation_tag": "restricted",
      "vpc_sc_perimeter": "perimeter-prod"
    },
    "labels": {
      "data_classification": "CONFIDENTIAL",
      "owner": "cloud-governance-team"
    },
    "protection": { "deletion_protection": true }
  }
}
```

**Response:**
```json
{
  "resource_id": "my-project/audit-logs-bucket",
  "resource_type": "storage_bucket",
  "platform": "gcp",
  "environment": "production",
  "total_controls_evaluated": 8,
  "passed": 8,
  "failed": 0,
  "not_applicable": 2,
  "critical_failures": 0,
  "high_failures": 0,
  "audit_ready": true,
  "results": [
    {
      "control_id": "CTRL-001",
      "control_name": "CMEK Encryption Required",
      "status": "PASS",
      "severity": "HIGH",
      "nfr_reference": "NFR-DATA-04",
      "detail": "Field 'encryption.kms_key_name' is present: projects/...",
      "remediation": null
    }
  ]
}
```

### `GET /controls`
List all available controls. Supports optional query filters:
- `?platform=gcp` — filter by cloud platform
- `?severity=CRITICAL` — filter by severity level

### `GET /controls/{control_id}`
Retrieve a single control definition by ID (e.g. `/controls/CTRL-003`).

---

## Running Locally

```bash
# Clone the repo
git clone https://github.com/sryoun10/cloud-control-validator.git
cd cloud-control-validator

# Install dependencies
pip install -r requirements.txt

# Start the API
uvicorn main:app --reload

# API docs available at:
# http://localhost:8000/docs  (Swagger UI)
# http://localhost:8000/redoc (ReDoc)
```

---

## Running Tests

```bash
pytest tests/ -v
```

Tests cover:
- Health check
- Control library listing and filtering
- Compliant resource validation (audit_ready: true)
- Non-compliant resource validation (CRITICAL/HIGH failure detection)
- Platform-scoped control applicability (Azure-only controls skipped on GCP resources)

---

## Project Structure

```
cloud-control-validator/
├── main.py                  # FastAPI application and route definitions
├── controls/
│   └── rules.yaml           # Governance control library (human-readable, version-controlled)
├── engine/
│   ├── models.py            # Pydantic request/response models
│   └── validator.py         # Control evaluation engine
├── tests/
│   └── test_validate.py     # Pytest test suite
└── requirements.txt
```

---

## Extending the Control Library

Controls are defined entirely in `controls/rules.yaml` — no code changes required to add new rules. Each control specifies:

| Field | Description |
|---|---|
| `id` | Unique control identifier (e.g. CTRL-011) |
| `name` | Human-readable control name |
| `description` | Governance rationale |
| `severity` | CRITICAL / HIGH / MEDIUM / LOW |
| `platforms` | Applicable platforms: `[gcp]`, `[azure]`, or `[gcp, azure]` |
| `resource_types` | Resource types this control applies to |
| `check_field` | Dot-notation path into the resource config JSON |
| `check_type` | `exists`, `is_true`, or `is_false` |
| `remediation` | Actionable remediation guidance |
| `nfr_reference` | NFR identifier for traceability |

---

## Background

Built to demonstrate Policy-as-Code patterns used in real enterprise cloud governance programs — specifically the kind of control validation, evidence generation, and audit-readiness workflows common in regulated financial services environments (SOX ITGC, GLBA). The control library and NFR reference structure mirrors a multi-cloud governance framework supporting both GCP and Azure platforms.
