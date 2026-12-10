"""Persist Sentinel decisions as Argus Detections (so autoresponse picks them up through
detection.created) and enqueue agent wake-ups. Runs off the event loop; bus events are
published by the caller afterwards, like ingest does."""
from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.exc import IntegrityError

from ..core.db import session_scope, set_tenant_context
from ..detections.engine import DetectionDraft, upsert_detection
from .engine import Decision
from .rules import SentinelRule

log = logging.getLogger('argus.sentinel')


def write(db_factory, rules: dict[str, SentinelRule], decision: Decision, attempts: int = 3) -> list[tuple[str, dict]]:
    """Upsert the decision's detections. Returns bus events [(topic, payload)] for created ones. A concurrent
    writer (another API replica) inserting the same fingerprint first is not an error: retry and update it."""
    for attempt in range(attempts):
        try:
            return _write_once(db_factory, rules, decision)
        except IntegrityError:
            if attempt == attempts - 1:
                raise
            log.info('detection fingerprint raced with another writer; retrying')
    return []


def _write_once(db_factory, rules: dict[str, SentinelRule], decision: Decision) -> list[tuple[str, dict]]:
    bus: list[tuple[str, dict]] = []
    if not decision.detections:
        return bus
    now = datetime.now(UTC)
    with session_scope(db_factory) as db:
        set_tenant_context(db, decision.tenant_id)
        for det in decision.detections:
            rule = rules.get(det.rule_id)
            if rule is None:
                log.warning('sentinel produced unknown rule %s', det.rule_id)
                continue
            draft = DetectionDraft(rule_id=det.rule_id, title=det.title, description=rule.description, severity=det.severity,
                                   confidence=min(1.0, 0.5 + 0.15 * det.level), entity=det.entity, entity_kind=det.entity_kind,
                                   evidence=det.evidence, fingerprint_parts=det.fingerprint_parts, window_bucket=det.window_bucket,
                                   first_seen_at=now, last_seen_at=now, tags=['airsec', f'level{det.level}'])
            detection, outcome = upsert_detection(db, decision.tenant_id, rule, draft)
            if outcome == 'created':
                bus.append(('detection.created', {'tenant_id': decision.tenant_id, 'detection_id': detection.id, 'rule_id': det.rule_id,
                                                  'severity': detection.severity, 'title': detection.title, 'entity': detection.entity,
                                                  'entity_kind': detection.entity_kind, 'confidence': detection.confidence,
                                                  'finding_id': detection.finding_id, 'sentinel_level': det.level}))
    return bus


def wake_payload(decision: Decision, wake: Any) -> dict:
    return {'level': wake.level, 'entity_kind': wake.entity_kind, 'entity': wake.entity, 'reason': wake.reason, 'agents': list(wake.agents),
            'event_id': decision.event_id, 'signals': decision.signals, 'host': getattr(wake, 'host', '')}
