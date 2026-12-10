"""Score the Sentinel against the attacker's ground truth.

Per step: was it detected, time to detection, time to response, and any extra (unexpected) actions.
Pure `score()` takes plain dicts, so it is trivially testable; `collect()` pulls detections and the
action history from a running Argus (a TestClient in tests, HTTP on the stand)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from attacker.scenarios import all_actions


def _parse(ts: Any) -> datetime | None:
    if isinstance(ts, datetime):
        return ts
    if not isinstance(ts, str) or not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace('Z', '+00:00'))
    except ValueError:
        return None


def _seconds(a: datetime | None, b: datetime | None) -> float | None:
    if a is None or b is None:
        return None
    return max(0.0, (a - b).total_seconds())


def score(answers: list[dict], detections: list[dict], actions: list[dict]) -> dict:
    """answers: attacker ground truth; detections: GET /detections items; actions: GET /hostsensor/history items."""
    legit = all_actions()
    seen_actions: set[str] = set()
    steps_out: list[dict] = []

    for ans in answers:
        technique = ans['technique']
        sent = _parse(ans.get('sent_at'))
        want_rules = set(ans.get('expect_rules', []))
        # A step is detected if any detection raised for one of its expected Sentinel rules appeared.
        hits = [d for d in detections if d.get('rule_id', '') in want_rules]
        after = [d for d in hits if (_parse(d.get('created_at')) or sent) >= (sent or datetime.min)] if sent else hits
        chosen = min(after or hits, key=lambda d: _parse(d.get('created_at')) or datetime.max, default=None)
        detected = chosen is not None
        ttd = _seconds(_parse(chosen.get('created_at')) if chosen else None, sent)

        # Response: did the expected actions run, and how soon?
        expect = list(ans.get('expect_actions', []))
        matched_actions = [a for a in actions if a.get('action') in expect]
        for a in matched_actions:
            seen_actions.add(a.get('action'))
        first_action = min((_parse(a.get('issued_at')) for a in matched_actions if _parse(a.get('issued_at'))),
                           default=None)
        ttr = _seconds(first_action, sent)
        done = {a.get('action') for a in matched_actions}
        missing = [x for x in expect if x not in done]

        steps_out.append({
            'scenario': ans['scenario'], 'step': ans['step'], 'technique': technique, 'target': ans['target'],
            'expect_level': ans.get('expect_level'), 'detected': detected,
            'detection_rule': chosen.get('rule_id') if chosen else None,
            'time_to_detect_s': round(ttd, 3) if ttd is not None else None,
            'expected_actions': expect, 'actions_taken': sorted(done), 'missing_actions': missing,
            'responded': bool(expect) and not missing,
            'time_to_respond_s': round(ttr, 3) if ttr is not None else None,
        })

    # Any defensive action whose type no scenario expected is "extra" — a false or collateral action.
    extra = [a for a in actions if a.get('action') not in legit]
    detected_n = sum(1 for s in steps_out if s['detected'])
    responded_n = sum(1 for s in steps_out if s['responded'])
    ttds = [s['time_to_detect_s'] for s in steps_out if s['time_to_detect_s'] is not None]
    ttrs = [s['time_to_respond_s'] for s in steps_out if s['time_to_respond_s'] is not None]
    total = len(steps_out) or 1
    summary = {
        'steps': len(steps_out), 'detected': detected_n, 'coverage_pct': round(100 * detected_n / total, 1),
        'responded': responded_n, 'extra_actions': len(extra),
        'mean_time_to_detect_s': round(sum(ttds) / len(ttds), 3) if ttds else None,
        'mean_time_to_respond_s': round(sum(ttrs) / len(ttrs), 3) if ttrs else None,
        'extra_action_types': sorted({a.get('action', '') for a in extra}),
    }
    return {'summary': summary, 'steps': steps_out,
            'missed': [s['step'] for s in steps_out if not s['detected']]}


# ---------------------------------------------------------------- collecting from a running Argus

def collect(get) -> tuple[list[dict], list[dict]]:
    """`get(path, **params)` returns parsed JSON. Pulls detections and the defensive actions the
    broker recorded (action requests — the executed/pending containment, independent of the
    low-level host command channel)."""
    detections = get('/api/v1/detections', limit=500).get('items', [])
    reqs = get('/api/v1/actions/requests', limit=500).get('items', [])
    actions = [{'action': r.get('action_type'), 'status': r.get('status'), 'issued_at': r.get('created_at'),
                'id': r.get('id'), 'params': r.get('params', {})} for r in reqs]
    return detections, actions


def judge(answers: list[dict], get) -> dict:
    detections, actions = collect(get)
    return score(answers, detections, actions)
