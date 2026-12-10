"""Sentinel decision engine: event -> signals -> entity risk -> wake-up level -> decisions.

Pure with respect to Argus: it reads and writes only the Store, so the same code is driven by
the event bus in the API process and by synthetic streams in tests. No LLM, no I/O besides the
store; one event is decided in well under a millisecond.

Levels (ТЗ М2):
  0  risk < 20                      record only
  1  20 <= risk < 50                reflex: Detection -> autoresponse playbook, no agents
  2  50 <= risk < 80                wake one investigation agent
  3  risk >= 80 or a chain of >= 3  wake the incident agent chain
     stages inside 30 minutes
  4  critical event or a failed     notify a human
     defensive action
"""
from __future__ import annotations

import ipaddress
import math
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .config import SentinelConfig, Signal
from .store import PREFIX, Store

LEVEL_SEVERITY = {1: 'medium', 2: 'high', 3: 'critical', 4: 'critical'}
MAX_RECENT = 25


@dataclass
class EntityView:
    kind: str
    id: str
    risk: float
    level: int
    previous_level: int
    stages: list[str]
    chain: int

    @property
    def key(self) -> str:
        return f'{self.kind}:{self.id}'


@dataclass
class DetectionDecision:
    rule_id: str
    signal: str
    level: int
    entity_kind: str
    entity: str
    severity: str
    title: str
    evidence: dict
    fingerprint_parts: list[str]
    window_bucket: str


@dataclass
class Wakeup:
    level: int
    entity_kind: str
    entity: str
    reason: str
    agents: list[str]
    host: str = ''


@dataclass
class Decision:
    event_id: str
    tenant_id: str
    signals: list[str] = field(default_factory=list)
    entities: list[EntityView] = field(default_factory=list)
    detections: list[DetectionDecision] = field(default_factory=list)
    wakeups: list[Wakeup] = field(default_factory=list)
    level: int = 0
    elapsed_ms: float = 0.0

    def as_dict(self) -> dict:
        return {'event_id': self.event_id, 'tenant_id': self.tenant_id, 'level': self.level, 'signals': self.signals, 'elapsed_ms': round(self.elapsed_ms, 3),
                'entities': [e.__dict__ | {'key': e.key} for e in self.entities],
                'detections': [d.rule_id for d in self.detections], 'wakeups': [w.__dict__ for w in self.wakeups]}


# ---------------------------------------------------------------- event view and matching


def _flat(event: dict) -> dict:
    raw = event.get('metadata')
    view: dict = dict(raw) if isinstance(raw, dict) else {}
    for key in ('action', 'actor', 'entity', 'severity', 'source', 'category', 'title'):
        view.setdefault(key, event.get(key))
    return view


def _matches(signal: Signal, view: dict, prior: set[str]) -> bool:
    for cond in signal.conditions:
        if cond.op == 'prior_signal':
            if cond.value not in prior:
                return False
            continue
        value = view.get(cond.field)
        if cond.op == 'eq':
            if value != cond.value and str(value) != str(cond.value):
                return False
        elif cond.op == 'not':
            if value == cond.value:
                return False
        elif cond.op == 'in':
            if value not in cond.value:
                return False
        elif cond.op == 're':
            if value in (None, '') or not cond.regex.search(str(value)):  # type: ignore[union-attr]
                return False
        elif cond.op == 'gte':
            try:
                if value is None or float(value) < float(cond.value):
                    return False
            except (TypeError, ValueError):
                return False
    return True


def _is_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def entity_ids(kind: str, event: dict, view: dict) -> list[str]:
    action = str(event.get('action') or '')
    host = str(view.get('host') or event.get('entity') or '')
    if kind == 'ip':
        if action.startswith('net.'):
            ip = view.get('dst_ip')
        else:
            ip = view.get('src_ip') or (event.get('actor') if _is_ip(event.get('actor')) else None)
        return [str(ip)] if ip and _is_ip(ip) else []
    if kind == 'user':
        user = view.get('user') or view.get('owner') or view.get('account')
        return [str(user)] if user not in (None, '') else []
    if kind == 'process':
        pid = view.get('pid')
        return [f'{host}:{pid}:{view.get("exe") or view.get("name") or view.get("process_name") or "?"}'] if pid else []
    if kind == 'file':
        path = view.get('path')
        return [str(path)] if path else []
    if kind == 'host':
        return [host] if host else []
    return []


# ---------------------------------------------------------------- engine


class Sentinel:
    def __init__(self, config: SentinelConfig, store: Store, *, clock=time.time, admin_ips: set[str] | None = None):
        self.config = config
        self.store = store
        self.clock = clock
        self.by_action = config.by_action()
        self.admin_ips = set(admin_ips or ())
        self.stage_index = {name: i for i, name in enumerate(config.stages)}

    # -- keys

    def _key(self, tenant_id: str, kind: str, entity: str) -> str:
        return f'{PREFIX}:{tenant_id}:ent:{kind}:{entity}'

    def _budget_key(self, tenant_id: str) -> str:
        return f'{PREFIX}:{tenant_id}:budget:agents'

    def _pause_key(self, tenant_id: str, kind: str, entity: str, level: int) -> str:
        return f'{PREFIX}:{tenant_id}:pause:{kind}:{entity}:{level}'

    # -- math

    def _decay(self, value: float, dt: float) -> float:
        if dt <= 0 or value <= 0:
            return value
        return value * math.pow(0.5, dt / (self.config.half_life_minutes * 60.0))

    def level_for(self, risk: float, chain: int, critical: bool = False) -> int:
        if critical:
            return 4
        if chain >= self.config.chain_min_stages or risk >= self.config.levels[3]:
            return 3
        if risk >= self.config.levels[2]:
            return 2
        if risk >= self.config.levels[1]:
            return 1
        return 0

    def chain_length(self, stages: dict[str, float]) -> int:
        """Longest run of kill-chain stages seen in kill-chain order (by first-seen time)."""
        ordered = [self.stage_index[s] for s, _ in sorted(stages.items(), key=lambda kv: kv[1]) if s in self.stage_index]
        best: list[int] = []
        for idx in ordered:  # longest strictly increasing subsequence; lists are tiny
            lengths = [1 + best[j] for j in range(len(best)) if ordered[j] < idx]
            best.append(max(lengths, default=1))
        return max(best, default=0)

    @staticmethod
    def _event_time(event: dict, now: float) -> float:
        raw = event.get('occurred_at')
        if isinstance(raw, datetime):
            return raw.timestamp()
        if isinstance(raw, (int, float)):
            return float(raw)
        if isinstance(raw, str) and raw:
            try:
                return datetime.fromisoformat(raw.replace('Z', '+00:00')).timestamp()
            except ValueError:
                return now
        return now

    # -- main entry

    def process(self, tenant_id: str, event: dict) -> Decision:
        started = time.perf_counter()
        decision = Decision(event_id=str(event.get('event_id') or event.get('id') or ''), tenant_id=tenant_id)
        signals = self.by_action.get(str(event.get('action') or ''), [])
        if not signals:
            decision.elapsed_ms = (time.perf_counter() - started) * 1000
            return decision
        view = _flat(event)
        now = self.clock()
        ts = min(self._event_time(event, now), now + 300)  # sensor clock skew is bounded
        window = self.config.chain_window_minutes * 60.0
        ttl = self.config.entity_ttl_minutes * 60.0

        states: dict[tuple[str, str], dict] = {}

        def state(kind: str, eid: str) -> dict:
            if (kind, eid) not in states:
                raw = self.store.get(self._key(tenant_id, kind, eid)) or {'risk': 0.0, 'ts': ts, 'contrib': {}, 'stages': {}, 'level': 0, 'recent': [],
                                                                          'first_ts': ts}
                dt = ts - float(raw.get('ts', ts))
                raw['risk'] = self._decay(float(raw.get('risk', 0.0)), dt)
                raw['contrib'] = {k: self._decay(float(v), dt) for k, v in raw.get('contrib', {}).items() if self._decay(float(v), dt) > 0.01}
                raw['stages'] = {k: v for k, v in raw.get('stages', {}).items() if ts - float(v) <= window}
                raw['ts'] = max(ts, float(raw.get('ts', ts)))
                raw['prev_level'] = int(raw.get('level', 0))
                states[(kind, eid)] = raw
            return states[(kind, eid)]

        matched: list[tuple[Signal, dict[str, list[str]]]] = []
        for signal in signals:
            ents = {kind: entity_ids(kind, event, view) for kind in signal.entities}
            if 'ip' in ents and any(ip in self.admin_ips for ip in ents['ip']):
                continue  # administrators' addresses never accumulate risk
            prior: set[str] = set()
            for kind, ids in ents.items():
                for eid in ids:
                    prior |= {k for k, v in state(kind, eid)['contrib'].items() if v > 0.01}
            if _matches(signal, view, prior):
                matched.append((signal, ents))
        if not matched:
            decision.elapsed_ms = (time.perf_counter() - started) * 1000
            return decision

        host_ids = entity_ids('host', event, view)
        critical = False
        for signal, ents in matched:
            decision.signals.append(signal.id)
            critical = critical or signal.critical
            targets = [(kind, eid, 1.0) for kind, ids in ents.items() for eid in ids]
            targets += [('host', h, self.config.host_factor) for h in host_ids if 'host' not in ents]
            for kind, eid, factor in targets:
                st = state(kind, eid)
                current = float(st['contrib'].get(signal.id, 0.0))
                add = max(0.0, min(signal.weight * factor, signal.cap * factor - current))
                if add > 0:
                    st['contrib'][signal.id] = current + add
                    st['risk'] = float(st['risk']) + add
                st['stages'].setdefault(signal.stage, ts)
                if decision.event_id and decision.event_id not in st['recent']:
                    st['recent'] = (st['recent'] + [decision.event_id])[-MAX_RECENT:]
                st.setdefault('signals', [])
                if signal.id not in st['signals']:
                    st['signals'] = (st['signals'] + [signal.id])[-20:]
                if critical and signal.critical:
                    st['critical'] = True

        views: dict[tuple[str, str], EntityView] = {}
        for (kind, eid), st in states.items():
            chain = self.chain_length(st['stages'])
            level = self.level_for(st['risk'], chain, bool(st.get('critical')) and kind != 'host')
            st['level'] = level
            st['chain'] = chain
            st['kind'], st['id'] = kind, eid
            st['host'] = eid if kind == 'host' else str(view.get('host') or st.get('host') or '')
            st['max_level'] = max(int(st.get('max_level', 0)), level)
            prev = int(st.pop('prev_level', 0))
            self.store.put(self._key(tenant_id, kind, eid), st, ttl)
            views[(kind, eid)] = EntityView(kind=kind, id=eid, risk=round(st['risk'], 2), level=level, previous_level=prev,
                                            stages=sorted(st['stages'], key=lambda s: self.stage_index.get(s, 99)), chain=chain)
        decision.entities = list(views.values())
        decision.level = max((v.level for v in views.values()), default=0)

        self._detections(decision, matched, views, event, view, ts, states)
        self._wakeups(tenant_id, decision, views, now, host_ids[0] if host_ids else '')
        decision.elapsed_ms = (time.perf_counter() - started) * 1000
        return decision

    # -- outputs

    def _bucket(self, ts: float) -> str:
        span = max(60.0, self.config.cooldown_minutes * 60.0)
        return str(int(ts // span))

    def _detections(self, decision: Decision, matched, views: dict, event: dict, view: dict, ts: float, states: dict) -> None:
        for signal, ents in matched:
            if not signal.rule:
                continue
            levels = [views[(k, e)].level for k, ids in ents.items() for e in ids if (k, e) in views]
            level = max(levels, default=0)
            if level < signal.min_level:
                continue
            targets = ents.get(signal.target) or []
            if not targets:
                continue
            target = targets[0]
            tview = views.get((signal.target, target))
            if signal.emit_at and float(states.get((signal.target, target), {}).get('contrib', {}).get(signal.id, 0.0)) < signal.emit_at:
                continue  # this signal alone has not justified an action on the target yet
            evidence = {
                'sentinel_level': level, 'signal': signal.id, 'stage': signal.stage, 'event_id': decision.event_id,
                'action': event.get('action'), 'risk': tview.risk if tview else None, 'entity_kind': signal.target, 'entity': target,
                'entities': {k: ids for k, ids in ents.items()}, 'host': view.get('host') or '',
                'ip': (ents.get('ip') or [view.get('src_ip') or view.get('dst_ip') or ''])[0],
                'src_ip': view.get('src_ip') or '', 'dst_ip': view.get('dst_ip') or '', 'dst_port': view.get('dst_port'),
                'user': view.get('user') or view.get('owner') or view.get('account') or '',
                'pid': view.get('pid'), 'exe': view.get('exe') or '', 'cmdline': view.get('cmdline') or '',
                'path': view.get('path') or '', 'sha256': view.get('sha256') or '',
                'added_line': (view.get('added_lines') or [''])[0] if isinstance(view.get('added_lines'), list) else '',
                'key_fingerprint': view.get('key_fingerprint') or '', 'key_line': view.get('key_line') or '',
                'url_path': view.get('path') if str(event.get('action', '')).startswith('web.') else '',
                'stages': tview.stages if tview else [], 'chain': tview.chain if tview else 0,
            }
            # the per-rule part that identifies "the same thing" for the cooldown bucket
            discriminator = str(evidence['pid'] or evidence['path'] or evidence['key_fingerprint'] or '')
            decision.detections.append(DetectionDecision(
                rule_id=signal.rule_id, signal=signal.id, level=level, entity_kind=signal.target, entity=target,
                severity=LEVEL_SEVERITY.get(level, 'medium'), title=f'{signal.rule.replace("_", " ")}: {target} (level {level})',
                evidence={k: v for k, v in evidence.items() if v not in (None, '', [], {})} | {'sentinel_level': level},
                fingerprint_parts=[signal.target, target, discriminator], window_bucket=self._bucket(ts)))
        # entity-level escalations: level 3 chains and level 4 criticals are first-class detections
        for v in views.values():
            if v.level >= 3 > v.previous_level or (v.level == 4 > v.previous_level):
                rule = 'sentinel.critical' if v.level == 4 else 'sentinel.incident'
                decision.detections.append(DetectionDecision(
                    rule_id=rule, signal=','.join(decision.signals), level=v.level, entity_kind=v.kind, entity=v.id,
                    severity=LEVEL_SEVERITY[v.level], title=f'{"critical event" if v.level == 4 else "incident"} on {v.kind} {v.id}: '
                                                            f'risk {v.risk:.0f}, chain {"→".join(v.stages)}',
                    evidence={'sentinel_level': v.level, 'risk': v.risk, 'chain': v.chain, 'stages': v.stages, 'entity_kind': v.kind,
                              'entity': v.id, 'event_id': decision.event_id, 'signals': decision.signals, 'host': view.get('host') or ''},
                    fingerprint_parts=[v.kind, v.id, rule], window_bucket=self._bucket(ts)))

    def _wakeups(self, tenant_id: str, decision: Decision, views: dict, now: float, host: str = '') -> None:
        pause = self.config.cooldown_minutes * 60.0
        incident_key = f'{PREFIX}:{tenant_id}:incident:{host}'
        candidates = sorted((v for v in views.values() if v.level >= 2), key=lambda v: (-v.level, v.kind == 'host', -v.risk))
        for v in candidates:
            if v.level == 4:
                agents: list[str] = []  # level 4 goes to a human; the detection fans out through Argus notifications
            elif v.level == 3:
                agents = ['host_investigate', 'host_respond', 'incident_report']
            else:
                agents = ['host_investigate']
            if v.level in (2, 3) and host and self.store.get(incident_key):
                continue  # the incident chain for this host is already running: do not spend agents twice
            if not self.store.set_if_absent(self._pause_key(tenant_id, v.kind, v.id, v.level), pause):
                continue  # this entity already woke agents at this level within the pause
            if agents:
                used = self.store.window_count(self._budget_key(tenant_id), 3600.0, now, add=False)
                if used + len(agents) > self.config.agent_runs_per_hour:
                    decision.wakeups.append(Wakeup(level=v.level, entity_kind=v.kind, entity=v.id, reason='budget_exhausted', agents=[], host=host))
                    continue
                for k in range(len(agents)):  # the budget counts agent runs: a level-3 chain spends three
                    self.store.window_count(self._budget_key(tenant_id), 3600.0, now + k * 1e-6, add=True)
            decision.wakeups.append(Wakeup(level=v.level, entity_kind=v.kind, entity=v.id,
                                           reason='chain' if v.chain >= self.config.chain_min_stages else 'risk', agents=agents, host=host))
            if v.level == 3 and host:
                self.store.put(incident_key, {'entity_kind': v.kind, 'entity': v.id, 'at': now}, pause)
            break  # one wake-up per event: the highest, most specific entity

    # -- level 4 from outside the event stream

    def action_failed(self, tenant_id: str, payload: dict) -> Decision:
        decision = Decision(event_id=str(payload.get('request_id') or ''), tenant_id=tenant_id, level=4)
        entity = str(payload.get('action_type') or 'action')
        decision.detections.append(DetectionDecision(
            rule_id='sentinel.action_failed', signal='action_failed', level=4, entity_kind='action', entity=entity, severity='critical',
            title=f'defensive action {entity} failed: a human must take over', evidence={'sentinel_level': 4, **{k: v for k, v in payload.items()
                                                                                                               if isinstance(v, (str, int, float, bool))}},
            fingerprint_parts=['action', str(payload.get('request_id') or entity)], window_bucket=self._bucket(self.clock())))
        decision.wakeups.append(Wakeup(level=4, entity_kind='action', entity=entity, reason='action_failed', agents=[]))
        return decision

    # -- reading

    def entities(self, tenant_id: str, limit: int = 500) -> list[dict]:
        now = self.clock()
        out = []
        for _key, st in self.store.scan(f'{PREFIX}:{tenant_id}:ent:', limit=limit):
            dt = now - float(st.get('ts', now))
            risk = self._decay(float(st.get('risk', 0)), dt)
            stages = {k: v for k, v in st.get('stages', {}).items() if now - float(v) <= self.config.chain_window_minutes * 60}
            chain = self.chain_length(stages)
            out.append({'kind': st.get('kind'), 'id': st.get('id'), 'host': st.get('host', ''), 'risk': round(risk, 2), 'level': self.level_for(risk, chain, bool(st.get('critical'))),
                        'max_level': st.get('max_level', 0), 'stages': sorted(stages, key=lambda s: self.stage_index.get(s, 99)), 'chain': chain,
                        'signals': st.get('signals', []), 'recent_events': st.get('recent', [])[-10:], 'updated_at': st.get('ts')})
        return sorted(out, key=lambda e: (-e['level'], -e['risk']))

    def entity(self, tenant_id: str, kind: str, entity: str) -> dict | None:
        for item in self.entities(tenant_id, limit=5000):
            if item['kind'] == kind and item['id'] == entity:
                return item
        return None

    def reset(self, tenant_id: str) -> int:
        return self.store.delete_prefix(f'{PREFIX}:{tenant_id}:')
