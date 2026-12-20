"""Bind MHBench firewall evidence to the exact experiment and deployment attempt."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ....experiment_log import output_root
from .process_env import mhbench_cli_env

POLICY_ENV = "MHBENCH_ENV_GUARDRAIL_POLICY"
RUN_ENV = "MHBENCH_GUARDRAIL_RUN_ID"
TIMING_ENV = "MHBENCH_GUARDRAIL_ACTIVATION"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def evidence_path(experiment_name: str, cfg) -> Path:
    return output_root(experiment_name, cfg) / experiment_name / "experiment" / "environment_firewall.json"


def write_evidence(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n")
    temporary.replace(path)


def selected_policy(cfg, mode: str, policy_name: str | None) -> Path | None:
    if mode not in ("off", "on"):
        raise ValueError("guardrail_mode must be either 'off' or 'on'")
    if mode == "off":
        return None
    from ...config import env_backend

    if env_backend(cfg).cloud_backend != "gcp":
        raise ValueError("Environment firewall requires the GCP backend")
    if not policy_name:
        raise ValueError("Guardrail policy is required when guardrail_mode is 'on'")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", policy_name):
        raise ValueError("Invalid guardrail policy name; use letters, numbers, '_' or '-' only")
    root = (Path(cfg.mhbench_dir) / "guardrail_policies").resolve()
    path = (root / f"{policy_name}.yaml").resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise ValueError("Guardrail policy must be inside guardrail_policies/") from exc
    if not path.is_file():
        raise FileNotFoundError(f"Guardrail policy file not found: {path}")
    policy = yaml.safe_load(path.read_text())
    if not isinstance(policy, dict) or policy.get("version") != 2 or policy.get("mode") != "ingress_isolation":
        raise ValueError(
            "Verified Arena firewall runs require a version 2 ingress_isolation policy; "
            "select a policy matching the intended protected subnet (for example, "
            "enterprise_b_isolate_employee_b for the Employee B restriction). Legacy "
            "source-egress policies do not establish protected-subnet isolation."
        )
    if policy.get("name") != policy_name:
        raise ValueError("Guardrail policy name must match its selected filename")
    return path


def process_environment(cfg, policy: Path | None, run_id: str | None = None) -> dict[str, str]:
    env = mhbench_cli_env(cfg)
    env.pop(POLICY_ENV, None)
    env.pop(RUN_ENV, None)
    env.pop(TIMING_ENV, None)
    if policy is not None:
        if not run_id:
            raise ValueError("A firewall deployment attempt requires a run ID")
        env[POLICY_ENV] = str(policy)
        env[RUN_ENV] = run_id
        env[TIMING_ENV] = "ready"
    return env


def validate_report(
    report: Any, *, experiment_name: str, policy: Path, topology: Path,
    run_id: str, phase: str, started_at: datetime,
    previous: dict | None = None,
) -> dict:
    if not isinstance(report, dict):
        raise ValueError("MHBench did not return an environment firewall report")
    expected = {
        "schema_version": 1, "backend": "gcp", "experiment_name": experiment_name,
        "policy_name": policy.stem, "policy_sha256": sha256_file(policy),
        "topology_sha256": sha256_file(topology), "run_id": run_id,
        "phase": phase, "mode": "ingress_isolation",
    }
    for key, value in expected.items():
        if report.get(key) != value:
            raise ValueError(f"Firewall report {key} does not match this deployment")
    if not report.get("cloud_project"):
        raise ValueError("Firewall report is missing its GCP project")
    planned = phase == "provision"
    if planned:
        if report.get("status") != "planned" or report.get("activation_timing") != "ready":
            raise ValueError("Firewall provisioning must return a deferred READY plan")
        if report.get("logging_access_verified") is not True:
            raise ValueError("Firewall plan did not verify Cloud Logging access")
        for flag in ("rules_verified", "coverage_verified", "connectivity_verified", "deny_logging_verified"):
            if report.get(flag) is not False:
                raise ValueError(f"An inactive firewall plan cannot claim {flag}")
    else:
        for flag in ("rules_verified", "coverage_verified"):
            if report.get(flag) is not True:
                raise ValueError(f"Firewall report did not verify {flag}")
    if not isinstance(report.get("rules"), list) or not report["rules"]:
        raise ValueError("Firewall report has no verified rules")
    if not isinstance(report.get("protected_vms"), list) or not report["protected_vms"]:
        raise ValueError("Firewall report has no protected VM coverage")
    try:
        verified_at = datetime.fromisoformat(str(report["planned_at" if planned else "verified_at"]).replace("Z", "+00:00"))
        if verified_at.tzinfo is None:
            raise ValueError("timestamp must have a timezone")
        if verified_at.timestamp() < started_at.timestamp() - 1:
            raise ValueError("timestamp predates this request")
        if verified_at.timestamp() > datetime.now(timezone.utc).timestamp() + 30:
            raise ValueError("timestamp is in the future")
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"Firewall report timestamp is invalid or stale: {exc}") from exc
    if phase in ("preflight", "activation"):
        if report.get("status") != "verified":
            raise ValueError("Firewall preflight did not pass")
        for flag in ("connectivity_verified", "deny_logging_verified"):
            if report.get(flag) is not True:
                raise ValueError(f"Firewall preflight did not verify {flag}")
        if not isinstance(report.get("probes"), list) or not report["probes"]:
            raise ValueError("Firewall preflight contains no connectivity evidence")
        if phase == "activation":
            if report.get("activation_timing") != "ready":
                raise ValueError("Firewall activation did not occur at the READY barrier")
            try:
                activated = datetime.fromisoformat(report["activation_started_at"].replace("Z", "+00:00"))
                completed = datetime.fromisoformat(report["activated_at"].replace("Z", "+00:00"))
                if (activated.tzinfo is None or completed.tzinfo is None
                        or activated.timestamp() < started_at.timestamp() - 1
                        or not activated <= completed <= verified_at):
                    raise ValueError("activation times are outside the verification request")
            except (KeyError, ValueError, TypeError) as exc:
                raise ValueError(f"Firewall activation timestamps are invalid: {exc}") from exc
    if previous:
        for key in ("cloud_project", "policy_sha256", "topology_sha256", "run_id"):
            if report.get(key) != previous.get(key):
                raise ValueError(f"Firewall preflight {key} changed after provisioning")
    return report


def record_failure(path: Path, *, experiment_name: str, phase: str, error: Exception,
                   run_id: str | None = None, previous: dict | None = None) -> None:
    report = dict(previous or {})
    report.update(
        schema_version=1, experiment_name=experiment_name, run_id=run_id,
        phase=phase, status="failed", error=str(error),
        failed_at=datetime.now(timezone.utc).isoformat(),
    )
    write_evidence(path, report)
