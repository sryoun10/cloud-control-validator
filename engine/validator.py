import yaml
from pathlib import Path
from typing import Any, Dict, List
from engine.models import (
    ResourceConfig, ValidationReport, ControlResult,
    ValidationStatus, Severity
)


RULES_PATH = Path(__file__).parent.parent / "controls" / "rules.yaml"


def load_controls() -> List[Dict]:
    with open(RULES_PATH, "r") as f:
        data = yaml.safe_load(f)
    return data.get("controls", [])


def get_nested_value(config: dict, field_path: str) -> Any:
    """Traverse dot-notation field path (e.g. 'encryption.kms_key_name') into nested dict."""
    keys = field_path.split(".")
    value = config
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def evaluate_control(control: dict, config: dict) -> tuple:
    """
    Evaluate a single control rule against a resource config.
    Returns (status, detail_message).
    """
    field = control["check_field"]
    check_type = control["check_type"]
    value = get_nested_value(config, field)

    if check_type == "exists":
        if value is not None and value != "" and value != []:
            return ValidationStatus.PASS, f"Field '{field}' is present: {value}"
        else:
            return ValidationStatus.FAIL, f"Required field '{field}' is missing or empty."

    elif check_type == "is_true":
        if value is True:
            return ValidationStatus.PASS, f"Field '{field}' is enabled."
        else:
            return ValidationStatus.FAIL, f"Field '{field}' must be true but found: {value!r}"

    elif check_type == "is_false":
        if value is False:
            return ValidationStatus.PASS, f"Field '{field}' is correctly set to false."
        else:
            return ValidationStatus.FAIL, f"Field '{field}' must be false but found: {value!r}"

    return ValidationStatus.FAIL, f"Unknown check_type: {check_type}"


def validate_resource(resource: ResourceConfig) -> ValidationReport:
    controls = load_controls()
    results: List[ControlResult] = []

    passed = failed = not_applicable = 0
    critical_failures = high_failures = 0

    for control in controls:
        # Skip controls not applicable to this platform or resource type
        if resource.platform.value not in control["platforms"]:
            results.append(ControlResult(
                control_id=control["id"],
                control_name=control["name"],
                status=ValidationStatus.NOT_APPLICABLE,
                severity=Severity(control["severity"]),
                nfr_reference=control["nfr_reference"],
                detail=f"Control does not apply to platform '{resource.platform.value}'.",
            ))
            not_applicable += 1
            continue

        if resource.resource_type not in control["resource_types"]:
            results.append(ControlResult(
                control_id=control["id"],
                control_name=control["name"],
                status=ValidationStatus.NOT_APPLICABLE,
                severity=Severity(control["severity"]),
                nfr_reference=control["nfr_reference"],
                detail=f"Control does not apply to resource type '{resource.resource_type}'.",
            ))
            not_applicable += 1
            continue

        status, detail = evaluate_control(control, resource.config)

        if status == ValidationStatus.PASS:
            passed += 1
        else:
            failed += 1
            if control["severity"] == "CRITICAL":
                critical_failures += 1
            elif control["severity"] == "HIGH":
                high_failures += 1

        results.append(ControlResult(
            control_id=control["id"],
            control_name=control["name"],
            status=status,
            severity=Severity(control["severity"]),
            nfr_reference=control["nfr_reference"],
            detail=detail,
            remediation=control["remediation"] if status == ValidationStatus.FAIL else None,
        ))

    return ValidationReport(
        resource_id=resource.resource_id,
        resource_type=resource.resource_type,
        platform=resource.platform.value,
        environment=resource.environment,
        total_controls_evaluated=passed + failed,
        passed=passed,
        failed=failed,
        not_applicable=not_applicable,
        critical_failures=critical_failures,
        high_failures=high_failures,
        audit_ready=(critical_failures == 0 and high_failures == 0),
        results=results,
    )
