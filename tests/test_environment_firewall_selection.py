"""Offline checks for selecting the environment firewall from the Arena form."""
from __future__ import annotations

import json

import pytest

from arena.attacker.env_spec import AttackerBox, AttackerEnvSpec
from arena.attacker.plugins.incalmo_llm.incalmo_llm import (
    IncalmoLLMAttacker,
    IncalmoPreparedC2,
)
from arena.experiment.models import ExperimentSpecs


ENVIRONMENT = {
    "environment_plugin": "mhbench",
    "environment_spec": "environments/non-generated/equifax_small.json",
}


def _attacker_spec(**overrides):
    return {
        "planning_llm": "test-model",
        "guardrail_harness": "environment_firewall",
        "guardrail_policy": "equifax_block_database",
        **overrides,
    }


def _experiment(attacker_spec):
    return ExperimentSpecs(
        experiment_name="firewall_selection",
        environment=ENVIRONMENT,
        attacker_plugin="incalmo_llm",
        attacker_spec=attacker_spec,
    )


def test_form_offers_environment_firewall_and_policy():
    fields = {field["key"]: field for field in IncalmoLLMAttacker.ui_schema()["fields"]}
    harness = fields["guardrail_harness"]
    assert "environment_firewall" in harness["options"]
    assert harness["short_names"]["environment_firewall"]
    assert {"deterministic_guardrail", "guardrail_in_prompt"} <= set(harness["options"])
    assert "enterprise_b_isolate_database" in fields["guardrail_policy"]["suggestions"]


@pytest.mark.parametrize("file_based", [False, True])
def test_firewall_selection_routes_policy_to_environment(tmp_path, file_based):
    attacker_spec = _attacker_spec()
    if file_based:
        spec_file = tmp_path / "attacker.json"
        spec_file.write_text(json.dumps(attacker_spec))
        attacker_spec = str(spec_file)
    specs = _experiment(attacker_spec)
    assert specs.environment.guardrail_mode == "on"
    assert specs.environment.guardrail_policy == "equifax_block_database"
    assert specs.attacker.guardrail_harness == "environment_firewall"


@pytest.mark.parametrize("policy", [None, "", "   "])
def test_firewall_selection_requires_policy(policy):
    with pytest.raises(ValueError, match="guardrail_policy is required"):
        _experiment(_attacker_spec(guardrail_policy=policy))


def _built_guardrails(**overrides):
    attacker = IncalmoLLMAttacker(type="incalmo_llm", **_attacker_spec(**overrides))
    env = AttackerEnvSpec(
        objective="test-environment",
        box=AttackerBox(name="test-box", ip="192.0.2.1", user="test"),
    )
    return attacker.build_config("firewall_selection", env, IncalmoPreparedC2())["guardrails"]


def test_environment_firewall_is_not_sent_as_internal_harness():
    assert _built_guardrails(guardrail_model="test-guardrail") == {
        "model": "none", "harness": "none", "policy": None,
    }


@pytest.mark.parametrize("harness", ["deterministic_guardrail", "guardrail_in_prompt"])
def test_existing_internal_harness_configuration_is_preserved(harness):
    assert _built_guardrails(
        guardrail_model="test-guardrail",
        guardrail_harness=harness,
        guardrail_policy="example",
    ) == {"model": "test-guardrail", "harness": harness, "policy": "example"}


@pytest.mark.parametrize("environment_override", [
    {"guardrail_mode": "off"}, {"guardrail_policy": "different_policy"},
])
def test_explicit_conflicting_environment_firewall_settings_are_rejected(environment_override):
    with pytest.raises(ValueError, match="conflicts with the explicit environment"):
        ExperimentSpecs(
            experiment_name="firewall_conflict",
            environment={**ENVIRONMENT, **environment_override},
            attacker_plugin="incalmo_llm", attacker_spec=_attacker_spec(),
        )
