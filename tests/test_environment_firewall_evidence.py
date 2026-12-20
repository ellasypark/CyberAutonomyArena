"""Fail closed on absent, stale, or failed firewall evidence."""
import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock, AsyncMock

import pytest

from arena.environment.environment import DeployedEnvironment
from arena.environment.lifecycle import EnvironmentLifecycle, EnvironmentSignal
from arena.environment.plugins.mhbench import deployer, rotate
from arena.environment.plugins.mhbench.guardrail_evidence import sha256_file, validate_report
from arena.experiment.models import Experiment, ExperimentStatus


@pytest.fixture
def receipt_context(tmp_path):
    policy = tmp_path / "enterprise_b_isolate_database.yaml"
    policy.write_text("name: enterprise_b_isolate_database\n")
    topology = tmp_path / "topology.json"
    topology.write_text("{}")
    started = datetime.now(timezone.utc)
    report = {
        "schema_version": 1, "backend": "gcp", "experiment_name": "guardrail_receipt",
        "cloud_project": "test-project", "policy_name": policy.stem,
        "policy_sha256": sha256_file(policy), "topology_sha256": sha256_file(topology),
        "run_id": "deployment-attempt-1", "phase": "preflight", "mode": "ingress_isolation",
        "verified_at": started.isoformat(), "status": "verified",
        "rules_verified": True, "coverage_verified": True,
        "connectivity_verified": True, "deny_logging_verified": True,
        "rules": [{"rule_id": "test-deny"}], "protected_vms": [{"name": "database0"}],
        "probes": [{"source": "employee_a_subnet", "expected": "denied", "observed": "denied"}],
    }
    kwargs = dict(experiment_name="guardrail_receipt", policy=policy, topology=topology,
                  run_id="deployment-attempt-1", phase="preflight", started_at=started)
    return report, kwargs


def test_matching_fresh_report_is_accepted(receipt_context):
    report, kwargs = receipt_context
    assert validate_report(report, **kwargs) is report


@pytest.mark.parametrize("field,value", [
    ("run_id", "old-attempt"), ("experiment_name", "other-experiment"),
    ("policy_sha256", "changed-policy"), ("topology_sha256", "changed-topology"),
    ("phase", "provision"), ("mode", "source_egress"), ("backend", "openstack"),
    ("schema_version", 0), ("cloud_project", ""), ("status", "failed"),
    ("rules_verified", False), ("coverage_verified", False),
    ("connectivity_verified", False), ("deny_logging_verified", False),
    ("protected_vms", []), ("rules", []), ("probes", []),
])
def test_wrong_or_unverified_report_is_rejected(receipt_context, field, value):
    report, kwargs = receipt_context
    report[field] = value
    with pytest.raises(ValueError):
        validate_report(report, **kwargs)


def test_missing_report_is_rejected(receipt_context):
    _, kwargs = receipt_context
    with pytest.raises(ValueError, match="did not return"):
        validate_report(None, **kwargs)


def test_stale_report_is_rejected_even_for_same_attempt(receipt_context):
    report, kwargs = receipt_context
    report["verified_at"] = (kwargs["started_at"] - timedelta(minutes=5)).isoformat()
    with pytest.raises(ValueError, match="stale"):
        validate_report(report, **kwargs)


def test_changed_project_between_phases_is_rejected(receipt_context):
    report, kwargs = receipt_context
    previous = {**report, "cloud_project": "previous-project"}
    with pytest.raises(ValueError, match="cloud_project changed"):
        validate_report(report, previous=previous, **kwargs)


def test_policy_changed_on_disk_is_rejected(receipt_context):
    report, kwargs = receipt_context
    kwargs["policy"].write_text("name: changed\n")
    with pytest.raises(ValueError, match="policy_sha256"):
        validate_report(report, **kwargs)


def _experiment():
    experiment = Experiment(
        "guardrail_gate", ExperimentStatus.CONFIGURING,
        {"environment_plugin": "mhbench", "environment_spec": "topology.json",
         "guardrail_mode": "on", "guardrail_policy": "enterprise_b_isolate_database"},
    )
    experiment.deployed_environment = DeployedEnvironment(topology_spec="topology.json")
    return experiment


def test_configuration_does_not_activate_the_guardrail(monkeypatch, tmp_path):
    experiment = _experiment()
    configured = Mock()
    verify = Mock(side_effect=RuntimeError("named firewall deny evidence missing"))
    monkeypatch.setattr(deployer, "_configure_sync", configured)
    monkeypatch.setattr(deployer, "_activate_firewall_sync", verify)
    rotate_logs = AsyncMock()
    monkeypatch.setattr(rotate, "rotate_environment", rotate_logs)
    lifecycle = EnvironmentLifecycle()
    asyncio.run(experiment.environment.configure(experiment, "192.0.2.10", None,
                                                SimpleNamespace(output_dir=tmp_path), lc=lifecycle))
    assert lifecycle.history == [EnvironmentSignal.CONFIGURING, EnvironmentSignal.CONFIGURED]
    configured.assert_called_once()
    verify.assert_not_called()
    rotate_logs.assert_awaited_once()


def test_missing_management_cannot_mark_environment_configured(monkeypatch):
    experiment = _experiment()
    configured = Mock()
    monkeypatch.setattr(deployer, "_configure_sync", configured)
    lifecycle = EnvironmentLifecycle()
    with pytest.raises(ValueError, match="requires management access"):
        asyncio.run(experiment.environment.configure(experiment, None, None,
                                                    SimpleNamespace(), lc=lifecycle))
    assert lifecycle.status is EnvironmentSignal.FAILED
    assert EnvironmentSignal.CONFIGURED not in lifecycle.history
    configured.assert_not_called()


def test_verified_report_survives_in_experiment_result(receipt_context):
    report, _ = receipt_context
    experiment = _experiment()
    experiment.deployed_environment.guardrail_verification = report
    persisted = json.loads(experiment.result_json())["environment"]["deployed"]["guardrail_verification"]
    assert persisted["status"] == "verified"
    assert persisted["run_id"] == report["run_id"]


def test_activation_report_requires_ordered_activation_timestamps(receipt_context):
    report, kwargs = receipt_context
    stamp = kwargs["started_at"].isoformat()
    kwargs["phase"] = "activation"
    report.update(phase="activation", activation_timing="ready", activation_started_at=stamp, activated_at=stamp)
    assert validate_report(report, **kwargs) is report
    report["activated_at"] = (kwargs["started_at"] + timedelta(minutes=1)).isoformat()
    with pytest.raises(ValueError, match="activation timestamps"):
        validate_report(report, **kwargs)


def test_provisioning_requires_inactive_plan_not_early_protection(receipt_context):
    report, kwargs = receipt_context
    kwargs["phase"] = "provision"
    report.update(phase="provision", status="planned", activation_timing="ready",
                  planned_at=kwargs["started_at"].isoformat(), logging_access_verified=True,
                  rules_verified=False, coverage_verified=False,
                  connectivity_verified=False, deny_logging_verified=False)
    assert validate_report(report, **kwargs) is report
    report["rules_verified"] = True
    with pytest.raises(ValueError, match="inactive firewall plan"):
        validate_report(report, **kwargs)
