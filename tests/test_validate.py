import pytest
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)


# --- Health Check ---

def test_root():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "operational"


# --- Controls Endpoints ---

def test_list_all_controls():
    response = client.get("/controls")
    assert response.status_code == 200
    controls = response.json()
    assert len(controls) >= 10
    assert all("control_id" in c for c in controls)


def test_filter_controls_by_platform():
    response = client.get("/controls?platform=gcp")
    assert response.status_code == 200
    for c in response.json():
        assert "gcp" in c["platforms"]


def test_filter_controls_by_severity():
    response = client.get("/controls?severity=CRITICAL")
    assert response.status_code == 200
    for c in response.json():
        assert c["severity"] == "CRITICAL"


def test_get_single_control():
    response = client.get("/controls/CTRL-001")
    assert response.status_code == 200
    assert response.json()["control_id"] == "CTRL-001"


def test_get_missing_control():
    response = client.get("/controls/CTRL-999")
    assert response.status_code == 404


# --- Validation: Passing resource ---

def test_validate_compliant_gcp_bucket():
    payload = {
        "resource_id": "my-project/audit-logs-bucket",
        "resource_type": "storage_bucket",
        "platform": "gcp",
        "environment": "production",
        "config": {
            "encryption": {"kms_key_name": "projects/my-project/locations/us/keyRings/kr/cryptoKeys/ck"},
            "logging": {"enabled": True},
            "access_control": {"public_access": False},
            "network": {
                "segmentation_tag": "restricted",
                "vpc_sc_perimeter": "perimeter-prod"
            },
            "labels": {
                "data_classification": "CONFIDENTIAL",
                "owner": "cloud-governance-team"
            },
            "protection": {"deletion_protection": True}
        }
    }
    response = client.post("/validate", json=payload)
    assert response.status_code == 200
    report = response.json()
    assert report["audit_ready"] is True
    assert report["critical_failures"] == 0
    assert report["high_failures"] == 0


# --- Validation: Failing resource ---

def test_validate_non_compliant_gcp_bucket():
    payload = {
        "resource_id": "my-project/unsecured-bucket",
        "resource_type": "storage_bucket",
        "platform": "gcp",
        "environment": "production",
        "config": {
            "access_control": {"public_access": True},
            "logging": {"enabled": False},
        }
    }
    response = client.post("/validate", json=payload)
    assert response.status_code == 200
    report = response.json()
    assert report["audit_ready"] is False
    assert report["failed"] > 0
    assert report["critical_failures"] >= 1  # public_access = True


# --- Validation: Platform filtering ---

def test_azure_controls_not_applied_to_gcp():
    """CTRL-005 (MFA on privileged accounts) is Azure-only — should be NOT_APPLICABLE for GCP."""
    payload = {
        "resource_id": "my-project/svc-account",
        "resource_type": "service_account",
        "platform": "gcp",
        "environment": "production",
        "config": {
            "iam": {"primitive_roles_present": False},
            "labels": {"owner": "iam-team"}
        }
    }
    response = client.post("/validate", json=payload)
    assert response.status_code == 200
    results = response.json()["results"]
    ctrl_005 = next((r for r in results if r["control_id"] == "CTRL-005"), None)
    assert ctrl_005 is not None
    assert ctrl_005["status"] == "NOT_APPLICABLE"


# --- Validation: audit_ready flag ---

def test_audit_ready_false_on_high_failure():
    payload = {
        "resource_id": "my-project/db-prod",
        "resource_type": "sql_instance",
        "platform": "gcp",
        "environment": "production",
        "config": {
            "logging": {"enabled": False},  # HIGH failure
            "access_control": {"public_access": False},
        }
    }
    response = client.post("/validate", json=payload)
    assert response.status_code == 200
    report = response.json()
    assert report["audit_ready"] is False
