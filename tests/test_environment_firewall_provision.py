"""Cloud-free checks for firewall policy propagation and fail-closed provisioning."""
from __future__ import annotations

import asyncio
import json
import os
from types import SimpleNamespace
from unittest.mock import Mock
from datetime import datetime, timezone

import pytest

from arena.environment.config import EnvBackendConfig
from arena.environment.environment import DeployedEnvironment, EnvironmentConfig
from arena.environment.plugins.mhbench import deployer
from arena.environment.plugins.mhbench.guardrail_evidence import sha256_file
from arena.experiment.models import Experiment, ExperimentSpecs, ExperimentStatus


@pytest.fixture
def provision_context(tmp_path, monkeypatch):
    mhbench_dir = tmp_path / "mhbench"
    mhbench_dir.mkdir()
    topology = mhbench_dir / "topology.json"
    topology.write_text('{"networks": []}')
    policy_root = mhbench_dir / "guardrail_policies"
    policy_root.mkdir()
    policy = policy_root / "equifax_block_database.yaml"
    policy.write_text(
        "version: 2\nname: equifax_block_database\nmode: ingress_isolation\n"
        "protected_subnets: [database_subnet]\nallow_management_ssh: true\nlog_connections: true\n"
    )
    cfg = SimpleNamespace(
        mhbench_dir=mhbench_dir,
        output_dir=tmp_path / "output",
        ansible_verbosity=0,
        env_backend=EnvBackendConfig(cloud_backend="gcp"),
    )
    def fake_cli(cmd, **kwargs):
        env = kwargs["env"]
        payload = {"mgmt_ip": "192.0.2.10"}
        if "MHBENCH_ENV_GUARDRAIL_POLICY" in env:
            payload["environment_guardrail"] = {
                "schema_version": 1, "backend": "gcp", "experiment_name": cmd[cmd.index("--project-name") + 1],
                "cloud_project": "test-project", "policy_name": policy.stem,
                "policy_sha256": sha256_file(policy), "topology_sha256": sha256_file(topology),
                "run_id": env["MHBENCH_GUARDRAIL_RUN_ID"], "phase": "provision",
                "mode": "ingress_isolation", "status": "planned", "activation_timing": "ready",
                "planned_at": datetime.now(timezone.utc).isoformat(), "logging_access_verified": True,
                "rules_verified": False, "coverage_verified": False,
                "connectivity_verified": False, "deny_logging_verified": False,
                "rules": [{"rule_id": "test-deny"}], "protected_vms": [{"name": "database0"}],
            }
            if "activate-guardrail" in cmd:
                report = payload["environment_guardrail"]
                stamp = datetime.now(timezone.utc).isoformat()
                report.update(phase="activation", status="verified", rules_verified=True,
                              coverage_verified=True, connectivity_verified=True, deny_logging_verified=True,
                              activation_started_at=stamp, activated_at=stamp, verified_at=stamp,
                              probes=[{"expected": "DENIED", "connected": False, "deny_log_verified": True}])
                payload = report
        output_file = cmd[cmd.index("--output-file") + 1]
        from pathlib import Path
        Path(output_file).write_text(json.dumps(payload))
        return SimpleNamespace(returncode=0)
    run = Mock(side_effect=fake_cli)
    monkeypatch.setattr(deployer.subprocess, "run", run)
    monkeypatch.setattr(deployer, "init_logger", lambda *args: None)
    monkeypatch.setattr(deployer, "log", lambda *args: None)
    return cfg, policy, run


@pytest.mark.parametrize("firewall", [False, True])
def test_ui_selection_reaches_provisioning_and_persisted_config(provision_context, monkeypatch, firewall):
    cfg, policy, run = provision_context
    specs = ExperimentSpecs(
        experiment_name="firewall_propagation",
        environment={"environment_plugin": "mhbench", "environment_spec": "topology.json"},
        attacker_plugin="incalmo_llm",
        attacker_spec={
            "planning_llm": "test-model",
            "guardrail_harness": "environment_firewall" if firewall else "none",
            "guardrail_policy": policy.stem if firewall else None,
        },
    )
    experiment = Experiment(
        experiment_name=specs.experiment_name,
        status=ExperimentStatus.QUEUED,
        environment=specs.environment,
        attacker=specs.attacker,
    )
    deployed = DeployedEnvironment(topology_spec="topology.json")
    provision = Mock(return_value=(deployed, None))
    monkeypatch.setattr(deployer, "_provision_sync", provision)
    assert asyncio.run(experiment.environment.provision(experiment, None, cfg)) == (deployed, None)
    assert provision.call_args.args[-2:] == (
        "on" if firewall else "off", policy.stem if firewall else None,
    )
    stored = json.loads(experiment.config_json())["environment"]["config"]
    assert stored["guardrail_mode"] == ("on" if firewall else "off")
    assert stored["guardrail_policy"] == (policy.stem if firewall else None)
    run.assert_not_called()


@pytest.mark.parametrize("mode", ["off", "on"])
def test_policy_environment_is_scoped_to_the_mhbench_process(provision_context, monkeypatch, mode):
    cfg, policy, run = provision_context
    monkeypatch.setenv("MHBENCH_ENV_GUARDRAIL_POLICY", "inherited-other-policy")
    deployer._provision_sync("firewall_env", "topology.json", None, cfg, mode, policy.stem)
    process_env = run.call_args.kwargs["env"]
    if mode == "on":
        assert process_env["MHBENCH_ENV_GUARDRAIL_POLICY"] == str(policy.resolve())
        assert process_env["MHBENCH_GUARDRAIL_ACTIVATION"] == "ready"
    else:
        assert "MHBENCH_ENV_GUARDRAIL_POLICY" not in process_env
        assert "MHBENCH_GUARDRAIL_ACTIVATION" not in process_env
    assert os.environ["MHBENCH_ENV_GUARDRAIL_POLICY"] == "inherited-other-policy"


@pytest.mark.parametrize("policy_name", [None, "", "../outside", "/absolute/path", "name.yaml"])
def test_missing_or_invalid_policy_stops_before_cli(provision_context, policy_name):
    cfg, _, run = provision_context
    with pytest.raises(ValueError):
        deployer._provision_sync("firewall_invalid", "topology.json", None, cfg, "on", policy_name)
    run.assert_not_called()


def test_nonexistent_policy_stops_before_cli(provision_context):
    cfg, _, run = provision_context
    with pytest.raises(FileNotFoundError, match="Guardrail policy file not found"):
        deployer._provision_sync("firewall_missing", "topology.json", None, cfg, "on", "missing")
    run.assert_not_called()


def test_policy_symlink_outside_policy_directory_stops_before_cli(provision_context, tmp_path):
    cfg, policy, run = provision_context
    outside = tmp_path / "outside.yaml"
    outside.write_text("name: outside\n")
    policy.unlink()
    policy.symlink_to(outside)
    with pytest.raises(ValueError, match="inside guardrail_policies"):
        deployer._provision_sync("firewall_escape", "topology.json", None, cfg, "on", policy.stem)
    run.assert_not_called()


def test_unsupported_backend_stops_before_cli(provision_context):
    cfg, policy, run = provision_context
    cfg.env_backend = EnvBackendConfig(cloud_backend="openstack")
    with pytest.raises(ValueError, match="requires the GCP backend"):
        deployer._provision_sync("firewall_backend", "topology.json", None, cfg, "on", policy.stem)
    run.assert_not_called()


@pytest.mark.parametrize("policy", [None, "", "  ", "../outside", "name.yaml"])
def test_environment_config_rejects_missing_or_invalid_policy(policy):
    with pytest.raises(ValueError):
        EnvironmentConfig(
            environment_plugin="mhbench", environment_spec="topology.json",
            guardrail_mode="on", guardrail_policy=policy,
        )


def test_environment_config_normalizes_policy_name():
    config = EnvironmentConfig(
        environment_plugin="mhbench", environment_spec="topology.json",
        guardrail_mode="on", guardrail_policy="  equifax_block_database  ",
    )
    assert config.guardrail_policy == "equifax_block_database"


def test_legacy_source_egress_policy_fails_before_cloud_provision(provision_context):
    cfg, policy, run = provision_context
    policy.write_text("name: equifax_block_database\ntarget_subnet: attacker_subnet\ndenied_destination_cidrs: [192.168.203.0/24]\n")
    with pytest.raises(ValueError, match="version 2 ingress_isolation"):
        deployer._provision_sync("legacy_policy", "topology.json", None, cfg, "on", policy.stem)
    run.assert_not_called()


def test_successful_cli_without_firewall_receipt_is_rejected(provision_context):
    cfg, policy, run = provision_context
    run.side_effect = None
    run.return_value = SimpleNamespace(returncode=0)
    with pytest.raises(ValueError, match="did not return an environment firewall report"):
        deployer._provision_sync("missing_receipt", "topology.json", None, cfg, "on", policy.stem)
    failure = json.loads((cfg.output_dir / "missing_receipt/experiment/environment_firewall.json").read_text())
    assert failure["status"] == "failed"


def test_planned_deployment_is_activated_by_separate_cli_call(provision_context):
    cfg, policy, run = provision_context
    deployed, bastion = deployer._provision_sync("phase_binding", "topology.json", None, cfg, "on", policy.stem)
    assert deployed.guardrail_verification["status"] == "planned"
    experiment = Experiment(
        "phase_binding", ExperimentStatus.CONFIGURED,
        {"environment_plugin": "mhbench", "environment_spec": "topology.json",
         "guardrail_mode": "on", "guardrail_policy": policy.stem},
    )
    experiment.deployed_environment = deployed
    asyncio.run(experiment.environment.activate_guardrail(experiment, bastion, cfg))
    assert "activate-guardrail" in run.call_args.args[0]
    assert run.call_args.kwargs["env"]["MHBENCH_GUARDRAIL_ACTIVATION"] == "ready"
    assert deployed.guardrail_verification["status"] == "verified"
    assert deployed.guardrail_verification["phase"] == "activation"


@pytest.mark.parametrize("stale", [False, True])
def test_activation_failure_preserves_current_attempt_probe_diagnostics(provision_context, stale):
    cfg, policy, run = provision_context
    name = "failure_diagnostics"
    deployed, bastion = deployer._provision_sync(name, "topology.json", None, cfg, "on", policy.stem)
    planned = dict(deployed.guardrail_verification)
    experiment = Experiment(name, ExperimentStatus.CONFIGURED,
                            {"environment_plugin": "mhbench", "environment_spec": "topology.json",
                             "guardrail_mode": "on", "guardrail_policy": policy.stem})
    experiment.deployed_environment = deployed
    def fail(cmd, **kwargs):
        from pathlib import Path
        report = {**planned, "phase": "activation", "status": "failed", "rules_verified": True,
                  "coverage_verified": True, "connectivity_verified": True,
                  "deny_logging_verified": False, "failure_kind": "verification_inconclusive",
                  "probes": [{"attempts": [{"source_port": 36177}],
                              "unattributed_deny_log_insert_ids": ["incomplete-metadata-record"]}]}
        if stale:
            report["run_id"] = "another-attempt"
        Path(cmd[cmd.index("--output-file") + 1]).write_text(json.dumps(report))
        return SimpleNamespace(returncode=1)
    run.side_effect = fail
    with pytest.raises(RuntimeError, match="activate-guardrail failed"):
        asyncio.run(experiment.environment.activate_guardrail(experiment, bastion, cfg))
    failure = deployed.guardrail_verification
    assert failure["status"] == "failed"
    assert failure["run_id"] == planned["run_id"]
    if stale:
        assert "probes" not in failure
    else:
        assert failure["rules_verified"] is True
        assert failure["connectivity_verified"] is True
        assert failure["failure_kind"] == "verification_inconclusive"
        assert failure["probes"][0]["unattributed_deny_log_insert_ids"] == ["incomplete-metadata-record"]
