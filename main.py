from fastapi import FastAPI, HTTPException
from typing import List
from engine.models import ResourceConfig, ValidationReport, ControlSummary, Severity
from engine.validator import validate_resource, load_controls

app = FastAPI(
    title="Cloud Control Validator",
    description=(
        "A Policy-as-Code API for validating cloud resource configurations against "
        "governance controls mapped to NFRs. Supports GCP and Azure resource types "
        "across IAM, encryption, logging, network segmentation, and data classification domains. "
        "Designed to support audit evidence generation and GRC sign-off workflows."
    ),
    version="1.0.0",
    contact={
        "name": "Steve Young",
        "url": "https://www.linkedin.com/in/stephen-r-young",
    },
)


@app.get("/", summary="Health check")
def root():
    return {
        "service": "Cloud Control Validator",
        "status": "operational",
        "version": "1.0.0",
        "docs": "/docs",
    }


@app.post(
    "/validate",
    response_model=ValidationReport,
    summary="Validate a resource configuration",
    description=(
        "Submit a cloud resource configuration as JSON. The engine evaluates applicable "
        "controls based on platform and resource type, returning a full audit report with "
        "pass/fail status per control, severity ratings, NFR references, and remediation guidance. "
        "The `audit_ready` flag is true only when zero CRITICAL or HIGH failures are present."
    ),
    tags=["Validation"],
)
def validate(resource: ResourceConfig):
    try:
        return validate_resource(resource)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get(
    "/controls",
    response_model=List[ControlSummary],
    summary="List all available controls",
    description=(
        "Returns the full control library with descriptions, severity ratings, applicable platforms, "
        "resource types, NFR references, and remediation guidance. Use this endpoint to understand "
        "control coverage before submitting a validation request."
    ),
    tags=["Controls"],
)
def list_controls(platform: str = None, severity: str = None):
    controls = load_controls()
    results = []

    for c in controls:
        if platform and platform.lower() not in c["platforms"]:
            continue
        if severity and severity.upper() != c["severity"]:
            continue
        results.append(ControlSummary(
            control_id=c["id"],
            name=c["name"],
            description=c["description"],
            severity=Severity(c["severity"]),
            platforms=c["platforms"],
            resource_types=c["resource_types"],
            nfr_reference=c["nfr_reference"],
            remediation=c["remediation"],
        ))

    return results


@app.get(
    "/controls/{control_id}",
    response_model=ControlSummary,
    summary="Get a specific control by ID",
    tags=["Controls"],
)
def get_control(control_id: str):
    controls = load_controls()
    for c in controls:
        if c["id"].upper() == control_id.upper():
            return ControlSummary(
                control_id=c["id"],
                name=c["name"],
                description=c["description"],
                severity=Severity(c["severity"]),
                platforms=c["platforms"],
                resource_types=c["resource_types"],
                nfr_reference=c["nfr_reference"],
                remediation=c["remediation"],
            )
    raise HTTPException(status_code=404, detail=f"Control '{control_id}' not found.")
