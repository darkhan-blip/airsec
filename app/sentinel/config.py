"""Sentinel configuration: weights, thresholds and signal definitions loaded from YAML."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

DEFAULT_PATH = Path(__file__).with_name('weights.yaml')
ENTITY_KINDS = ('ip', 'user', 'process', 'file', 'host')
OPERATORS = ('in', 're', 'gte', 'not')


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Condition:
    field: str
    op: str  # eq | in | re | gte | not | prior_signal
    value: Any
    regex: re.Pattern | None = None


@dataclass(frozen=True)
class Signal:
    id: str
    action: str
    weight: float
    cap: float
    stage: str
    entities: tuple[str, ...]
    conditions: tuple[Condition, ...] = ()
    rule: str = ''
    target: str = ''
    min_level: int = 1
    emit_at: float = 0.0
    critical: bool = False

    @property
    def rule_id(self) -> str:
        return f'sentinel.{self.rule}' if self.rule else ''


@dataclass
class SentinelConfig:
    signals: list[Signal]
    half_life_minutes: float = 10.0
    chain_window_minutes: float = 30.0
    chain_min_stages: int = 3
    cooldown_minutes: float = 5.0
    agent_runs_per_hour: int = 20
    entity_ttl_minutes: float = 120.0
    host_factor: float = 0.5
    levels: dict[int, float] = field(default_factory=lambda: {1: 20.0, 2: 50.0, 3: 80.0})
    stages: list[str] = field(default_factory=lambda: ['recon', 'access', 'execution', 'persistence', 'exfiltration'])

    def by_action(self) -> dict[str, list[Signal]]:
        out: dict[str, list[Signal]] = {}
        for sig in self.signals:
            out.setdefault(sig.action, []).append(sig)
        return out

    def rule_ids(self) -> list[str]:
        return sorted({s.rule_id for s in self.signals if s.rule_id})


def _condition(key: str, value: Any, patterns: dict[str, str], signal_id: str) -> Condition:
    if key == 'prior_signal':
        return Condition(field='', op='prior_signal', value=str(value))
    name, _, op = key.partition('__')
    op = op or 'eq'
    if op != 'eq' and op not in OPERATORS:
        raise ConfigError(f'{signal_id}: unknown operator {op!r}')
    regex = None
    if op == 're':
        try:
            regex = re.compile(patterns.get(str(value), str(value)))
        except re.error as exc:
            raise ConfigError(f'{signal_id}: bad regex for {key}: {exc}') from exc
    if op == 'in' and not isinstance(value, list):
        raise ConfigError(f'{signal_id}: {key} needs a list')
    return Condition(field=name, op=op, value=value, regex=regex)


def parse(data: dict) -> SentinelConfig:
    if not isinstance(data, dict) or not isinstance(data.get('signals'), list):
        raise ConfigError('weights file needs a signals list')
    stages = [str(s) for s in data.get('stages') or SentinelConfig.__dataclass_fields__['stages'].default_factory()]  # type: ignore[misc]
    patterns = {str(k): str(v) for k, v in (data.get('patterns') or {}).items()}
    signals: list[Signal] = []
    seen: set[str] = set()
    for raw in data['signals']:
        sid = str(raw.get('id') or '')
        if not sid or sid in seen:
            raise ConfigError(f'signal id missing or duplicated: {sid!r}')
        seen.add(sid)
        entities = tuple(str(e) for e in raw.get('entities') or [])
        if not entities or any(e not in ENTITY_KINDS for e in entities):
            raise ConfigError(f'{sid}: entities must be a subset of {ENTITY_KINDS}')
        stage = str(raw.get('stage') or '')
        if stage not in stages:
            raise ConfigError(f'{sid}: unknown stage {stage!r}')
        target = str(raw.get('target') or '')
        if raw.get('rule') and target not in entities:
            raise ConfigError(f'{sid}: target {target!r} must be one of its entities')
        weight = float(raw.get('weight', 0))
        signals.append(Signal(id=sid, action=str(raw['action']), weight=weight, cap=float(raw.get('cap', weight)), stage=stage, entities=entities,
                              conditions=tuple(_condition(k, v, patterns, sid) for k, v in (raw.get('when') or {}).items()),
                              rule=str(raw.get('rule') or ''), target=target, min_level=int(raw.get('min_level', 1)),
                              emit_at=float(raw.get('emit_at', 0)),
                              critical=bool(raw.get('critical', False))))
    levels = {int(k): float(v) for k, v in (data.get('levels') or {1: 20, 2: 50, 3: 80}).items()}
    if sorted(levels) != [1, 2, 3] or not levels[1] < levels[2] < levels[3]:
        raise ConfigError('levels must define increasing thresholds for 1, 2 and 3')
    return SentinelConfig(signals=signals, half_life_minutes=float(data.get('half_life_minutes', 10)),
                          chain_window_minutes=float(data.get('chain_window_minutes', 30)), chain_min_stages=int(data.get('chain_min_stages', 3)),
                          cooldown_minutes=float(data.get('cooldown_minutes', 5)), agent_runs_per_hour=int(data.get('agent_runs_per_hour', 20)),
                          entity_ttl_minutes=float(data.get('entity_ttl_minutes', 120)), host_factor=float(data.get('host_factor', 0.5)),
                          levels=levels, stages=stages)


def load(path: str | Path | None = None) -> SentinelConfig:
    with open(path or DEFAULT_PATH, encoding='utf-8') as fh:
        return parse(yaml.safe_load(fh))
