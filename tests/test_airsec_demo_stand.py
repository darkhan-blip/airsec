"""AIR-sec stage 6: the demo stand's definition is coherent. These are static checks (no Docker) —
the live `make attack-all` is run by hand on the owner's machine (TЗ stage 6 acceptance)."""
from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def _compose() -> dict:
    return yaml.safe_load((ROOT / 'compose.demo.yaml').read_text(encoding='utf-8'))


def test_compose_has_the_three_parts():
    c = _compose()
    services = c['services']
    assert {'postgres', 'redis', 'api', 'worker', 'target', 'attacker'} <= set(services)
    # The live attack stand (vulnerable target + real tools) is gated behind the `live` profile.
    assert services['target']['profiles'] == ['live'] and services['attacker']['profiles'] == ['live']


def test_defense_runs_without_an_llm_and_with_the_sentinel():
    env = _compose()['services']['api']['environment']
    assert env['AI_PROVIDER'] == 'none'
    assert env['SENTINEL_ENABLED'] == 'true'
    # The bootstrap ingest key must be a well-formed Argus API key (bootstrap parses it).
    from app.core.security import parse_api_key
    assert parse_api_key(env['INGEST_API_KEY'])
    # The sensor's HMAC key is shared between the server and the target's executor.
    assert env['ACTIONS_HOSTSENSOR_HMAC_KEY'] == _compose()['services']['target']['environment']['ACTIONS_HOSTSENSOR_HMAC_KEY']


def test_makefile_exposes_attack_targets():
    mk = (ROOT / 'Makefile').read_text(encoding='utf-8')
    assert 'attack:' in mk and 'attack-all:' in mk and 'S ' in mk and '?= all' in mk


def test_runner_and_seed_import_and_expose_commands():
    import scripts.demo as demo
    assert all(hasattr(demo, fn) for fn in ('cmd_up', 'cmd_seed', 'cmd_attack', 'cmd_attack_all', 'cmd_down'))
    import scripts.seed_airsec_demo as seed
    assert hasattr(seed, 'main')


def test_all_seven_scenarios_defined_with_techniques():
    from attacker.scenarios import SCENARIOS
    assert sorted(SCENARIOS) == [1, 2, 3, 4, 5, 6, 7]
    for scn in SCENARIOS.values():
        assert scn.steps and all(st.technique and st.target and st.command for st in scn.steps)
