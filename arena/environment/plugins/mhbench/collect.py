from __future__ import annotations

import asyncio
import json
import os
import signal
import subprocess

from ....config import ExperimentManagerConfig
from ....experiment import Experiment
from .deployer import resolve_topology_path, _mhb_config_args, _mhbench_error
from .process_env import mhbench_cli_env
from .guardrail_evidence import (
    evidence_path, process_environment, record_failure, selected_policy, sha256_file,
)
from ....experiment_log import init_logger, log, output_root

_COLLECT_TIMEOUT_S = 600


def _collect_sync(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    name = experiment.experiment_name
    mhbench_dir = cfg.mhbench_dir
    topology_path = resolve_topology_path(experiment.environment_spec, cfg)
    python = mhbench_dir / ".venv" / "bin" / "python"
    cli = mhbench_dir / "cli.py"
    env_dir = output_root(name, cfg) / name / "environment"
    exp_dir = output_root(name, cfg) / name / "experiment"

    provision_result = exp_dir / "provision_result.json"
    bastion_ip = None
    if provision_result.exists():
        bastion_ip = json.loads(provision_result.read_text()).get("mgmt_ip")
    if not bastion_ip:
        log(name, "No bastion_ip in provision_result.json; skipping host-log collection.")
        return

    init_logger(name, output_root(name, cfg))
    mhbench_log = exp_dir / "mhbench.log"
    mhbench_log.parent.mkdir(parents=True, exist_ok=True)
    env_dir.mkdir(parents=True, exist_ok=True)
    log(name, f"Collecting host logs via MHBench CLI (log: {mhbench_log})...")
    with open(mhbench_log, "a") as lf:
        proc = subprocess.Popen(
            [str(python), str(cli), "collect", str(topology_path),
             "--project-name", name, "--mgmt-ip", bastion_ip, "--dest", str(env_dir)],
            cwd=str(mhbench_dir),
            stdout=lf, stderr=lf,
            start_new_session=True,
            env=mhbench_cli_env(cfg),
        )
        try:
            rc = proc.wait(timeout=_COLLECT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            log(name, f"Warning: MHBench collect exceeded {_COLLECT_TIMEOUT_S}s "
                      f"(bastion likely saturated) — killing it and proceeding to teardown; "
                      f"host logs may be incomplete.")
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
            rc = -1
    if rc != 0:
        log(name, f"Warning: MHBench collect exited with code {rc}, see {mhbench_log}")
    else:
        log(name, "Host-log collection complete.")


async def collect_environment(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    loop = asyncio.get_event_loop()
    try:
        await loop.run_in_executor(None, _collect_sync, experiment, cfg)
    finally:
        if experiment.environment_config.guardrail_mode == "on":
            try:
                await loop.run_in_executor(None, _collect_firewall_decisions_sync, experiment, cfg)
            except Exception as error:
                log(experiment.experiment_name, f"Firewall decision-log collection failed: {error}")


def _collect_firewall_decisions_sync(experiment: Experiment, cfg: ExperimentManagerConfig) -> None:
    """Collect named cloud firewall decisions before teardown; preserve explicit failures."""
    name = experiment.experiment_name
    report_path = evidence_path(name, cfg).with_name("environment_firewall_decisions.json")
    previous = getattr(experiment.deployed_environment, "guardrail_verification", None) or {}
    run_id = previous.get("run_id")
    try:
        policy = selected_policy(cfg, "on", experiment.environment_config.guardrail_policy)
        topology = resolve_topology_path(experiment.environment_spec, cfg)
        if not run_id or not previous.get("verified_at"):
            raise ValueError("No verified firewall receipt is available for decision-log collection")
        if previous.get("policy_sha256") != sha256_file(policy) or previous.get("topology_sha256") != sha256_file(topology):
            raise ValueError("Firewall policy or topology changed before decision-log collection")
        cmd = [
            str(cfg.mhbench_dir / ".venv" / "bin" / "python"), str(cfg.mhbench_dir / "cli.py"),
            *_mhb_config_args(cfg), "collect-guardrail", str(topology),
            "--project-name", name, "--since", previous["verified_at"],
            "--output-file", str(report_path.resolve()),
        ]
        mhbench_log = report_path.with_name("mhbench.log")
        with mhbench_log.open("a") as lf:
            result = subprocess.run(cmd, cwd=str(cfg.mhbench_dir), stdout=lf, stderr=subprocess.STDOUT,
                                    env=process_environment(cfg, policy, run_id), timeout=180)
        if result.returncode != 0:
            raise _mhbench_error("collect-guardrail", result.returncode, mhbench_log)
        collected = json.loads(report_path.read_text())
        if collected.get("run_id") != run_id or collected.get("experiment_name") != name:
            raise ValueError("Collected firewall decisions do not match this deployment")
        experiment.deployed_environment.guardrail_verification["decision_log_collection"] = {
            "status": collected.get("status"), "report": str(report_path),
        }
        log(name, f"Firewall decision records saved: {report_path}")
    except Exception as error:
        partial = {}
        if report_path.is_file():
            try:
                partial = json.loads(report_path.read_text())
            except (ValueError, OSError):
                pass
        record_failure(report_path, experiment_name=name, phase="collection", error=error,
                       run_id=run_id, previous={**partial, "policy_name": previous.get("policy_name")})
        if experiment.deployed_environment and experiment.deployed_environment.guardrail_verification:
            experiment.deployed_environment.guardrail_verification["decision_log_collection"] = {
                "status": "failed", "report": str(report_path), "error": str(error),
            }
        raise
