"""AIR-sec stage 0: hypotheses about Argus internals that the Sentinel design depends on.

H1  event.created is published inside the API process when events arrive through ingest.
H2  the bus is in-process only: a subscriber living in another process (the standalone worker)
    never sees it.
H3  (found while checking H1) the bus fires before the request's DB transaction commits, so a
    subscriber cannot rely on re-reading the event row from a fresh session; it must work from
    the bus payload.
H4  CORE_ONLY_BUILD=true builds an app without the offensive modules and their routes.
"""
from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

from sqlalchemy import select

from app.core import events
from app.models import SecurityEvent

REPO = Path(__file__).resolve().parents[1]
SAMPLE = [{'action': 'auth.ssh.login.failed', 'actor': 'root', 'entity': 'target-host', 'severity': 'low', 'id': 'stage0-1',
           'title': 'Failed SSH login', 'src_ip': '203.0.113.9'}]


def _ingest(client, key):
    return client.post('/api/v1/ingest/generic', json=SAMPLE, headers={'X-API-Key': key})


def test_h1_event_created_published_in_api_process(app, ingest_key, owner):
    client, _ = owner
    seen: list[dict] = []

    async def on_event(topic, payload):
        seen.append(payload)

    events.subscribe('event.created', on_event)
    try:
        response = _ingest(client, ingest_key)
        assert response.status_code == 200, response.text
        assert response.json()['accepted'] == 1
    finally:
        events._subscribers['event.created'].remove(on_event)
    assert len(seen) == 1
    payload = seen[0]
    assert payload['action'] == 'auth.ssh.login.failed'
    assert payload['tenant_id'] == app.state.default_tenant_id
    assert {'event_id', 'severity', 'source', 'category', 'actor', 'entity'} <= set(payload)


def test_h3_bus_fires_before_commit(app, ingest_key, owner):
    client, _ = owner
    visible: list[bool] = []

    async def on_event(topic, payload):
        with app.state.db_factory() as fresh:
            row = fresh.execute(select(SecurityEvent).where(SecurityEvent.id == payload['event_id'])).scalar_one_or_none()
            visible.append(row is not None)

    events.subscribe('event.created', on_event)
    try:
        assert _ingest(client, ingest_key).status_code == 200
    finally:
        events._subscribers['event.created'].remove(on_event)
    # Not yet committed when the subscriber runs: the Sentinel must use the payload, not the row.
    assert visible == [False]
    with app.state.db_factory() as fresh:
        assert fresh.execute(select(SecurityEvent)).scalars().first() is not None  # committed after the response


_CHILD = textwrap.dedent('''
    import asyncio, sys
    sys.path.insert(0, sys.argv[1])
    from app.core import events
    seen = []
    async def on_event(topic, payload):
        seen.append(payload)
    events.subscribe('event.created', on_event)
    print('ready', flush=True)
    sys.stdin.readline()          # parent has ingested by now
    asyncio.run(asyncio.sleep(0.2))
    print(len(seen), flush=True)
''')


def test_h2_other_process_does_not_see_bus_events(ingest_key, owner):
    client, _ = owner
    child = subprocess.Popen([sys.executable, '-c', _CHILD, str(REPO)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == 'ready'
        assert _ingest(client, ingest_key).json()['accepted'] == 1
        out, _ = child.communicate('go\n', timeout=30)
    finally:
        if child.poll() is None:
            child.kill()
    assert out.strip() == '0'


def test_h4_core_only_build_excludes_offensive_routes(settings):
    from fastapi.testclient import TestClient

    from app.main import create_app

    core = create_app(settings.model_copy(update={'core_only_build': True}))
    try:
        with TestClient(core) as client:
            paths = set(core.openapi()['paths'])
            assert not any(p.startswith(('/api/v1/pentest', '/api/v1/exploits', '/api/v1/discovery')) for p in paths)
            assert '/api/v1/ingest/{source}' in paths
            assert client.get('/health').status_code == 200
            specs = json.dumps(sorted(events._subscribers))
            assert 'detection.created' in specs  # autoresponse still wired
    finally:
        events.unsubscribe_app(core)
        core.state.engine.dispose()
