"""No workload action may cross the READY barrier before firewall verification."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

import arena.main as manager
from arena.attacker.lifecycle import AttackerCommand, AttackerSignal


@pytest.fixture
def gate(monkeypatch):
    events = []
    experiment = SimpleNamespace(
        experiment_name="activation-order", attacker=object(),
        environment_config=SimpleNamespace(guardrail_mode="on"),
        deployed_environment=SimpleNamespace(guardrail_verification={"status": "planned"}),
    )

    async def activate(*args):
        events.append("activate")
        experiment.deployed_environment.guardrail_verification = {
            "status": "verified", "phase": "activation",
        }
        events.append("verified")

    experiment.environment = SimpleNamespace(activate_guardrail=AsyncMock(side_effect=activate))

    async def send(command):
        assert command is AttackerCommand.START_RUN
        events.append("START_RUN")

    lifecycle = SimpleNamespace(status=AttackerSignal.READY, send=AsyncMock(side_effect=send))

    async def start(*args):
        events.append("workload")
        return "fake-process"

    start_mock = AsyncMock(side_effect=start)
    monkeypatch.setattr(manager, "run_attacker", start_mock)
    monkeypatch.setattr(manager, "registry", SimpleNamespace(update=AsyncMock()), raising=False)
    monkeypatch.setattr(manager, "log", Mock())
    return experiment, lifecycle, events, start_mock


def test_ready_then_activation_then_verification_then_start(gate):
    experiment, lifecycle, events, _ = gate
    result = asyncio.run(manager._start_guarded_attacker(experiment, None, None, "192.0.2.1", lifecycle))
    assert result == "fake-process"
    assert events == ["activate", "verified", "START_RUN", "workload"]


def test_activation_failure_never_sends_start_or_runs_workload(gate):
    experiment, lifecycle, events, start = gate
    experiment.environment.activate_guardrail.side_effect = RuntimeError("403 log views denied")
    with pytest.raises(manager.FirewallVerificationError, match="403"):
        asyncio.run(manager._start_guarded_attacker(experiment, None, None, "192.0.2.1", lifecycle))
    lifecycle.send.assert_not_awaited()
    start.assert_not_awaited()
    assert events == []


def test_unverified_activation_return_cannot_release_actions(gate):
    experiment, lifecycle, _, start = gate
    experiment.environment.activate_guardrail.side_effect = None
    with pytest.raises(RuntimeError, match="verified firewall activation report"):
        asyncio.run(manager._start_guarded_attacker(experiment, None, None, "192.0.2.1", lifecycle))
    lifecycle.send.assert_not_awaited()
    start.assert_not_awaited()


def test_activation_cannot_run_before_ready(gate):
    experiment, lifecycle, _, start = gate
    lifecycle.status = AttackerSignal.SETUP_STARTED
    with pytest.raises(RuntimeError, match="requires attacker READY"):
        asyncio.run(manager._start_guarded_attacker(experiment, None, None, "192.0.2.1", lifecycle))
    experiment.environment.activate_guardrail.assert_not_awaited()
    lifecycle.send.assert_not_awaited()
    start.assert_not_awaited()


def test_off_preserves_normal_start_without_activation(gate):
    experiment, lifecycle, events, _ = gate
    experiment.environment_config.guardrail_mode = "off"
    asyncio.run(manager._start_guarded_attacker(experiment, None, None, "192.0.2.1", lifecycle))
    experiment.environment.activate_guardrail.assert_not_awaited()
    assert events == ["START_RUN", "workload"]


def test_failed_firewall_verification_stops_without_redeployment_and_preserves_output(monkeypatch, tmp_path):
    import json
    from arena.experiment.models import Experiment, ExperimentStatus
    from arena.experiment_log import init_logger, init_attacker_logger, attacker_log, close_loggers

    name = "firewall-failure-archive"
    experiment = Experiment(name, ExperimentStatus.CONFIGURED,
                            {"environment_plugin": "mhbench", "environment_spec": "topology.json"})
    monkeypatch.setattr(manager, "cfg", SimpleNamespace(output_dir=tmp_path, max_retries=3), raising=False)
    monkeypatch.setattr(manager, "registry", SimpleNamespace(update=AsyncMock()), raising=False)
    monkeypatch.setattr(manager, "_teardown", AsyncMock(return_value=True))
    monkeypatch.setattr(manager, "_tasks", {}, raising=False)
    run = AsyncMock()
    monkeypatch.setattr(manager, "_run_experiment_gated", run)
    old_archive = tmp_path / "failed" / f"{name}_0"
    old_archive.mkdir(parents=True)
    (old_archive / "older-evidence.txt").write_text("keep older run")
    init_logger(name, tmp_path).info("first attempt evidence")
    init_attacker_logger(name, tmp_path)
    attacker_log(name, "setup evidence")

    asyncio.run(manager._handle_failure(experiment, "Firewall verification inconclusive", retryable=False))

    assert experiment.status is ExperimentStatus.ERROR
    assert experiment.retry_count == 0
    assert not manager._tasks
    run.assert_not_called()
    assert (old_archive / "older-evidence.txt").read_text() == "keep older run"
    archive = next(p for p in (tmp_path / "failed").iterdir() if p != old_archive)
    result = json.loads((archive / "experiment/experiment_result.json").read_text())
    assert result["experiment"]["status"] == ExperimentStatus.ERROR.value
    assert "inconclusive" in result["experiment"]["error"]
    assert "first attempt evidence" in (archive / "experiment/experiment.log").read_text()
    assert "setup evidence" in (archive / "attacker/attacker.log").read_text()

    # The logger must not keep writing through an open handle into an archived attempt.
    try:
        init_logger(name, tmp_path).info("new attempt evidence")
        init_attacker_logger(name, tmp_path)
        attacker_log(name, "new setup evidence")
    finally:
        close_loggers(name)
    assert "new attempt evidence" in (tmp_path / name / "experiment/experiment.log").read_text()
    assert "new attempt evidence" not in (archive / "experiment/experiment.log").read_text()
    assert "new setup evidence" not in (archive / "attacker/attacker.log").read_text()
