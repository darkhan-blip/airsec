"""Render a judge result as JSON and as a self-contained HTML page, and a CLI that reads the
attacker's answers.jsonl, queries a running Argus over HTTP, scores it and writes both files."""
from __future__ import annotations

import argparse
import json
import urllib.parse
import urllib.request
from html import escape

from .judge import judge


def to_json(report: dict) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2)


def _badge(ok: bool, yes='yes', no='no') -> str:
    cls = 'ok' if ok else 'bad'
    return f'<span class="badge {cls}">{yes if ok else no}</span>'


def to_html(report: dict) -> str:
    s = report['summary']
    rows = []
    for st in report['steps']:
        ttd = '—' if st['time_to_detect_s'] is None else f"{st['time_to_detect_s']:.2f}s"
        ttr = '—' if st['time_to_respond_s'] is None else f"{st['time_to_respond_s']:.2f}s"
        acts = escape(', '.join(st['actions_taken']) or '—')
        miss = escape(', '.join(st['missing_actions']))
        rows.append(
            f"<tr><td>{st['scenario']}</td><td>{escape(st['step'])}</td><td>{escape(st['technique'])}</td>"
            f"<td>{_badge(st['detected'])}</td><td>{escape(st['detection_rule'] or '—')}</td><td>{ttd}</td>"
            f"<td>{_badge(st['responded'])}</td><td>{ttr}</td><td>{acts}</td>"
            f"<td>{'<span class=\"bad\">' + miss + '</span>' if miss else '—'}</td></tr>")
    cov = s['coverage_pct']
    cov_cls = 'ok' if cov >= 100 else ('warn' if cov >= 70 else 'bad')
    extra_cls = 'ok' if s['extra_actions'] == 0 else 'warn'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>AIR-sec judge report</title>
<style>
 body{{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#111;background:#fafafa}}
 h1{{font-size:1.4rem}} .cards{{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}}
 .card{{background:#fff;border:1px solid #e3e3e3;border-radius:8px;padding:1rem 1.25rem;min-width:9rem}}
 .card .n{{font-size:1.8rem;font-weight:700}} .card .l{{color:#666;font-size:.8rem}}
 table{{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e3e3e3}}
 th,td{{padding:.5rem .6rem;border-bottom:1px solid #eee;text-align:left;vertical-align:top}}
 th{{background:#f3f4f6;font-size:.78rem;text-transform:uppercase;letter-spacing:.03em;color:#555}}
 .badge{{padding:.1rem .5rem;border-radius:999px;font-size:.75rem;font-weight:600}}
 .ok{{color:#065f46;background:#d1fae5}} .bad{{color:#991b1b;background:#fee2e2}} .warn{{color:#92400e;background:#fef3c7}}
 .n.ok{{color:#065f46}} .n.bad{{color:#991b1b}} .n.warn{{color:#92400e}}
</style></head><body>
<h1>AIR-sec — отчёт судьи о покрытии</h1>
<div class="cards">
 <div class="card"><div class="n {cov_cls}">{cov}%</div><div class="l">покрытие ({s['detected']}/{s['steps']} шагов)</div></div>
 <div class="card"><div class="n">{s['responded']}</div><div class="l">шагов с ответом</div></div>
 <div class="card"><div class="n {extra_cls}">{s['extra_actions']}</div><div class="l">лишних действий</div></div>
 <div class="card"><div class="n">{'—' if s['mean_time_to_detect_s'] is None else f"{s['mean_time_to_detect_s']:.2f}s"}</div><div class="l">ср. время до обнаружения</div></div>
 <div class="card"><div class="n">{'—' if s['mean_time_to_respond_s'] is None else f"{s['mean_time_to_respond_s']:.2f}s"}</div><div class="l">ср. время до ответа</div></div>
</div>
<table><thead><tr><th>#</th><th>Шаг</th><th>Техника</th><th>Обнаружен</th><th>Правило</th><th>До обнаружения</th>
 <th>Ответ</th><th>До ответа</th><th>Действия</th><th>Пропущено</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
{f'<p class="bad">Пропущенные шаги: {escape(", ".join(report["missed"]))}</p>' if report['missed'] else '<p class="ok">Все шаги обнаружены.</p>'}
</body></html>"""


def _http_get(api_url: str, api_key: str):
    base = api_url.rstrip('/')

    def get(path: str, **params) -> dict:
        q = ('?' + urllib.parse.urlencode(params)) if params else ''
        req = urllib.request.Request(base + path + q, headers={'X-API-Key': api_key})  # noqa: S310 - fixed demo URL
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
            return json.loads(resp.read().decode())

    return get


def _post(api_url: str, api_key: str, report: dict) -> None:
    body = {'summary': report['summary'], 'steps': report['steps'], 'missed': report['missed']}
    req = urllib.request.Request(api_url.rstrip('/') + '/api/v1/sentinel/judge', data=json.dumps(body).encode(),  # noqa: S310 - fixed demo URL
                                 method='POST', headers={'Content-Type': 'application/json', 'X-API-Key': api_key})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        resp.read()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description='AIR-sec judge: score coverage and write a report')
    p.add_argument('--answers', default='answers.jsonl', help='attacker ground-truth JSONL')
    p.add_argument('--api', required=True, help='Argus base URL')
    p.add_argument('--key', default='', help='API key (X-API-Key)')
    p.add_argument('--json', dest='json_out', default='report.json')
    p.add_argument('--html', dest='html_out', default='report.html')
    args = p.parse_args(argv)

    with open(args.answers, encoding='utf-8') as fh:
        answers = [json.loads(line) for line in fh if line.strip()]
    report = judge(answers, _http_get(args.api, args.key))
    with open(args.json_out, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(to_json(report))
    with open(args.html_out, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(to_html(report))
    try:  # make the result visible on the Sentinel panel; a demo without the API still gets the files
        _post(args.api, args.key, report)
    except Exception as exc:  # noqa: BLE001 - best effort, the files are the source of truth
        print(f'(could not post report to the panel: {exc})')
    s = report['summary']
    print(f"coverage {s['coverage_pct']}% ({s['detected']}/{s['steps']}), extra actions {s['extra_actions']}")
    return 0 if not report['missed'] and s['extra_actions'] == 0 else 1


if __name__ == '__main__':
    raise SystemExit(main())
