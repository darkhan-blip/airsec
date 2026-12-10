"""AIR-sec stage 5: the scripted attacker and the judge, end to end, with AI_PROVIDER=none.

Replays all seven scenarios through the real pipeline (ingest -> bus -> Sentinel -> detections ->
autonomous playbooks -> broker), then runs the judge the way the demo stand does and checks the
coverage report: every scenario detected, the expected containment taken, and no extra (collateral)
action. Proves the judge scores correctly on recorded results (TЗ stage 5 acceptance)."""
from __future__ import annotations

from app.models.detections import Detection
from attacker.run import answers_for, build_batch, run
from attacker.scenarios import SCENARIOS
from judge.judge import score
from judge.report import to_html, to_json
from sqlalchemy import select
from tests.conftest import wait_for
from tests.test_airsec_agents import _arm, lab  # noqa: F401 - lab is a fixture reused here

# Rules that reliably fire for each scenario (the incident rule depends on risk merge, so not required).
RELIABLE = {'sentinel.recon', 'sentinel.bruteforce', 'sentinel.web_attack', 'sentinel.webshell',
            'sentinel.web_exec_process', 'sentinel.reverse_shell', 'sentinel.persistence_cron',
            'sentinel.persistence_ssh_key', 'sentinel.web_exec'}


def _api_get(client, headers):
    def get(path, **params):
        r = client.get(path, params=params, headers=headers)
        assert r.status_code == 200, (path, r.status_code, r.text[:300])
        return r.json()
    return get


def test_judge_scores_full_coverage_without_llm(app, owner, ingest_key, lab, db):  # noqa: F811
    client, headers = owner
    _arm(app, client, headers)

    def send(batch):
        r = client.post('/api/v1/ingest/hostsensor', json=batch, headers={'X-API-Key': ingest_key})
        assert r.status_code in (200, 202), r.text

    answers = run(send)
    assert len(answers) == 8  # seven scenarios, six have one scored step and scenario 6 has two

    def detections_ready():
        db.expire_all()
        rules = set(db.execute(select(Detection.rule_id)).scalars().all())
        return RELIABLE.issubset(rules)
    wait_for(detections_ready, timeout=40, interval=0.1)

    # Let the autonomous playbooks' broker requests land, then judge against the live API.
    def actions_ready():
        db.expire_all()
        get = _api_get(client, headers)
        _, actions = __import__('judge.judge', fromlist=['collect']).collect(get)
        taken = {a['action'] for a in actions}
        return {'host.firewall.rate_limit_ip', 'host.firewall.block_ip', 'host.file.quarantine',
                'host.process.suspend', 'host.cron.disable_entry', 'host.ssh.revoke_key'}.issubset(taken)
    wait_for(actions_ready, timeout=40, interval=0.1)

    get = _api_get(client, headers)
    detections = get('/api/v1/detections', limit=500)['items']
    reqs = get('/api/v1/actions/requests', limit=500)['items']
    actions = [{'action': r['action_type'], 'status': r['status'], 'issued_at': r['created_at']} for r in reqs]
    report = score(answers, detections, actions)

    # Every scenario was detected.
    assert report['summary']['coverage_pct'] == 100.0, report['missed']
    assert report['summary']['detected'] == 8
    # No collateral action — in particular, the irreversible host.process.kill never ran autonomously.
    assert report['summary']['extra_actions'] == 0, report['summary']['extra_action_types']
    assert not any(a['action'] == 'host.process.kill' for a in actions)
    # Scenarios 1-6 (deterministic playbooks) got their expected containment.
    for st in report['steps']:
        if st['scenario'] <= 6:
            assert st['responded'], (st['scenario'], st['missing_actions'])
    # The report renders to JSON and HTML.
    assert '"coverage_pct": 100.0' in to_json(report)
    html = to_html(report)
    assert 'отчёт судьи' in html and '<table>' in html


def test_judge_flags_a_missed_step_and_extra_action():
    """Pure scorer: a step with no matching detection is 'missed'; an unexpected action is 'extra'."""
    scn = SCENARIOS[2]  # SSH brute force -> sentinel.bruteforce -> block_ip
    answers = answers_for(scn, __import__('datetime').datetime(2026, 1, 1, tzinfo=__import__('datetime').UTC))
    # No detections at all, and an unexpected destructive action recorded.
    report = score(answers, detections=[],
                   actions=[{'action': 'host.process.kill', 'status': 'executed', 'issued_at': None}])
    assert report['summary']['coverage_pct'] == 0.0
    assert report['missed'] == [answers[0]['step']]
    assert report['summary']['extra_actions'] == 1
    assert 'host.process.kill' in report['summary']['extra_action_types']


def test_attacker_batch_is_valid_ingest_shape():
    from datetime import UTC, datetime
    batch = build_batch(SCENARIOS[1], datetime(2026, 1, 1, tzinfo=UTC))
    assert batch['sensor']['host'] == 'target'
    assert batch['events'] and all({'id', 'ts', 'action', 'actor', 'entity', 'fields'} <= set(e) for e in batch['events'])
