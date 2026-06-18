from pydantic import BaseModel, Field
from typing import Optional, Any, Dict, List
from enum import Enum


class Platform(str, Enum):
    gcp = "gcp"
    azure = "azure"
    aws = "aws"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ValidationStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ResourceConfig(BaseModel):
    resource_id: str = Field(..., description="Unique identifier for the resource (e.g. project/resource-name)")
    resource_type: str = Field(..., description="Type of cloud resource (e.g. storage_bucket, vm_instance)")
    platform: Platform = Field(..., description="Cloud platform: gcp or azure")
    environment: Optional[str] = Field(default="production", description="Deployment environment (production, staging, dev)")
    config: Dict[str, Any] = Field(..., description="Nested resource configuration key-value pairs to validate against controls")


class ControlResult(BaseModel):
    control_id: str
    control_name: str
    status: ValidationStatus
    severity: Severity
    nfr_reference: str
    detail: Optional[str] = None
    remediation: Optional[str] = None


class ValidationReport(BaseModel):
    resource_id: str
    resource_type: str
    platform: str
    environment: str
    total_controls_evaluated: int
    passed: int
    failed: int
    not_applicable: int
    critical_failures: int
    high_failures: int
    audit_ready: bool = Field(..., description="True only if zero CRITICAL or HIGH failures")
    results: List[ControlResult]


class ControlSummary(BaseModel):
    control_id: str
    name: str
    description: str
    severity: Severity
    platforms: List[str]
    resource_types: List[str]
    nfr_reference: str
    remediation: str
