// AIR-sec Sentinel panel (stage 5 / M6): live event feed, entity risk, incident agent runs,
// executed defensive actions with rollback, and the last judge coverage report.
import { get, post } from '../api.js';
import { $, bind, esc, heading, panel, metrics, table, tag, empty, note, time, num, fmt } from '../ui.js';

const LEVELS = { 0: 'quiet', 1: 'watch', 2: 'investigate', 3: 'incident', 4: 'critical' };
const levelTag = (n) => `<span class="state-tag ${n >= 3 ? 'rejected' : n === 2 ? 'pending' : 'approved'}">L${esc(n)} ${esc(LEVELS[n] || '')}</span>`;

function coveragePanel(j) {
  if (!j || j.available === false) return panel({ title: 'Judge coverage', sub: 'Last attack run', body: empty('No judge run recorded yet', 'Run make attack-all on the demo stand') });
  const s = j.summary || {};
  const cls = (s.coverage_pct >= 100) ? 'approved' : (s.coverage_pct >= 70 ? 'pending' : 'rejected');
  const body = metrics([
    { label: 'Coverage', value: `${s.coverage_pct ?? '—'}%`, caption: `${s.detected ?? '—'}/${s.steps ?? '—'} steps` },
    { label: 'Responded', value: num(s.responded), caption: 'steps with a defensive action' },
    { label: 'Extra actions', value: num(s.extra_actions), caption: (s.extra_action_types || []).join(', ') || 'none' },
    { label: 'Mean detect', value: s.mean_time_to_detect_s == null ? '—' : `${s.mean_time_to_detect_s}s`, caption: 'time to detection' },
  ]) + (j.missed && j.missed.length ? note(`Missed steps: ${esc(j.missed.join(', '))}`, 'danger') : '') +
    `<div class="subtle" style="margin-top:.5rem">Received ${esc(fmt(j.received_at))} · <span class="state-tag ${cls}">judge</span></div>`;
  return panel({ title: 'Judge coverage', sub: 'Last attack run', body });
}

export default {
  async render({ root }) {
    root.innerHTML = heading('AIR-sec', 'Sentinel',
      'Real-time host defense: streaming risk, incident agents and autonomous response. All data is read from the Argus API; all actions went through the broker.') +
      '<div data-stat></div><div data-judge></div><div data-ents></div><div data-runs></div><div data-acts></div><div data-feed></div>';

    const [status, ents, decisions, wakeups, agentRuns, actionRuns, judge] = await Promise.all([
      get('/sentinel/status').catch(() => null),
      get('/sentinel/entities', { min_level: 0, limit: 100 }).catch(() => null),
      get('/sentinel/decisions', { limit: 40 }).catch(() => null),
      get('/sentinel/wakeups').catch(() => null),
      get('/agents/runs', { limit: 20 }).catch(() => null),
      get('/actions/runs', { limit: 40 }).catch(() => null),
      get('/sentinel/judge').catch(() => null),
    ]);

    const entItems = ents?.items || [];
    const wakeItems = wakeups?.items || [];
    $('[data-stat]', root).innerHTML = metrics([
      { label: 'Tracked entities', value: num(entItems.length), caption: 'with live risk' },
      { label: 'At incident level', value: num(entItems.filter(e => e.level >= 3).length), caption: 'level 3+' },
      { label: 'Wake-ups', value: num(wakeItems.length), caption: 'agent escalations' },
      { label: 'Events decided', value: num(status?.decided ?? status?.events ?? '—'), caption: 'since start' },
    ]);
    $('[data-judge]', root).innerHTML = coveragePanel(judge);

    $('[data-ents]', root).innerHTML = panel({
      title: 'Entities by risk', sub: 'Current risk and level per host, process, user, address or file',
      body: entItems.length ? table({
        columns: [
          { label: 'Kind', render: e => tag(e.kind) },
          { label: 'Entity', render: e => `<span class="mono">${esc(e.id || e.entity || '')}</span>` },
          { label: 'Risk', render: e => num(Math.round(e.risk ?? 0)) },
          { label: 'Level', render: e => levelTag(e.level ?? 0) },
          { label: 'Stages', render: e => esc((e.stages || []).join(' → ') || '—') },
          { label: 'Updated', render: e => time(e.updated_at || e.last_at) },
        ], rows: [...entItems].sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0)),
      }) : empty('No entities carry risk right now'),
    });

    const runs = (agentRuns?.items || []).filter(r => String(r.spec || '').startsWith('host_') || String(r.spec || '').startsWith('incident'));
    $('[data-runs]', root).innerHTML = panel({
      title: 'Incident agents', sub: 'Investigate, respond (proposes only) and report — runs with AI_PROVIDER=none too',
      body: runs.length ? table({
        columns: [
          { label: 'Agent', render: r => `<span class="mono">${esc(r.spec)}</span>` },
          { label: 'Status', render: r => tag(r.status) },
          { label: 'Provider', render: r => esc(r.provider || '—') },
          { label: 'Verdict / summary', render: r => esc((r.result?.verdict || r.result?.summary || r.result?.title || '').toString().slice(0, 140) || '—') },
          { label: 'When', render: r => time(r.created_at) },
        ], rows: runs,
      }) : empty('No incident agent runs yet'),
    });

    const executed = (actionRuns?.items || []).filter(r => !r.dry_run);
    $('[data-acts]', root).innerHTML = panel({
      title: 'Defensive actions', sub: 'Executed through the broker (audited, reversible where possible)',
      body: executed.length ? table({
        columns: [
          { label: 'Action', render: r => `<span class="mono">${esc(r.result?.action || r.action_type || r.request_id || '')}</span>` },
          { label: 'Status', render: r => tag(r.rolled_back_at ? 'rolled back' : r.status) },
          { label: 'Result', render: r => esc((r.result?.summary || '').slice(0, 120) || '—') },
          { label: 'When', render: r => time(r.created_at) },
          { label: '', render: r => (r.has_rollback_payload && !r.rolled_back_at)
              ? `<button class="btn small" data-act="rollback" data-id="${esc(r.id)}">Roll back</button>` : '' },
        ], rows: executed,
      }) : empty('No defensive actions executed'),
    });

    $('[data-feed]', root).innerHTML = panel({
      title: 'Event stream', sub: 'Most recent Sentinel decisions',
      body: (decisions?.items || []).length ? table({
        columns: [
          { label: 'Action', render: d => `<span class="mono">${esc(d.action || '')}</span>` },
          { label: 'Entity', render: d => `<span class="mono">${esc(d.entity || '')}</span>` },
          { label: 'Level', render: d => levelTag(d.level ?? 0) },
          { label: 'Reason', render: d => esc((d.reason || '').slice(0, 80) || '—') },
          { label: 'When', render: d => time(d.at || d.occurred_at) },
        ], rows: decisions.items,
      }) : empty('No decisions yet'),
    });

    bind(root, {
      rollback: async (el) => {
        el.disabled = true;
        try {
          await post(`/actions/runs/${el.dataset.id}/rollback`, {});
          el.closest('tr')?.classList.add('muted');
          el.replaceWith(Object.assign(document.createElement('span'), { className: 'state-tag', textContent: 'rolling back…' }));
        } catch (e) { el.disabled = false; }
      },
    });
  },
};
