/* 值守 OpsCopilot v2.0 · 核心工具、外壳路由、运行概览、服务监测 */
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const pad2 = n => String(n).padStart(2, '0');

const ROLE_NAMES = { sre: '值班 SRE', admin: '值班负责人', intern: '实习研发' };
const ROLE_FULL = { sre: '值班 SRE', admin: '值班负责人', intern: '实习研发（只读）' };
const TOOL_CN = {
  rollback_release: '回滚版本', set_rate_limit: '调整限流', restart_service: '滚动重启', none: '无需变更',
  get_metrics: '查询服务指标', query_logs: '查询运行日志', get_deploy_history: '查询发布记录', query_runbook: '检索应急规范',
  health_checks: '真实健康检查记录', dependencies_config: '已配置依赖关系',
};
const SERVICE_CN = { 'gateway-api': '网关服务', 'order-service': '订单服务', 'payment-service': '支付服务', 'search-service': '检索服务' };
const FAILURE_CN = { timeout: '响应超时', http_status: '状态码不符', network: '连接失败', tls: 'TLS 证书校验失败', invalid: '请求无效', blocked: '目标地址被安全策略拦截', slow: '响应缓慢' };
const APPROVAL_CATEGORY_LABELS = { pending: '待审批', executed: '已执行', rejected: '已拒绝', expired: '已超时', version_conflict: '版本冲突', failed: '执行失败' };
const LIFECYCLE_OPTIONS = [
  ['', '全部状态'], ['diagnosing', '排查中'], ['awaiting_human', '待人工处理'], ['waiting_approval', '等待审批'],
  ['executing', '执行中'], ['observing', '观察恢复'], ['recovered', '已恢复'], ['closed', '已关闭'], ['failed', '处理失败'],
];
const AUDIT_CATEGORY_OPTIONS = [
  ['', '全部事件'], ['service', '服务配置'], ['monitor', '监测检测'], ['incident', '故障事件'], ['diagnosis', 'Agent 排查'],
  ['approval', '审批与执行'], ['security', '安全拦截'], ['drill', '故障演练'], ['settings', '系统配置'], ['notification', '通知'],
];
const RANGE_OPTIONS = [['', '全部时间'], ['24h', '近 24 小时'], ['7d', '近 7 天'], ['30d', '近 30 天']];

const state = {
  settings: null, roles: {}, role: localStorage.getItem('ops.role') || 'sre',
  renderSeq: 0,
};

function esc(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function val(v, dash = '—') { return v === null || v === undefined || v === '' ? dash : v; }
function svcName(v) { return SERVICE_CN[v] || v || '未知服务'; }
function toolName(v) { return TOOL_CN[v] || v || '未知操作'; }
function humanize(text) {
  let s = String(text || '').replace(/`/g, '');
  for (const en of Object.keys(SERVICE_CN)) s = s.split(en).join(SERVICE_CN[en]);
  for (const en of Object.keys(TOOL_CN)) if (en !== 'none') s = s.split(en).join(TOOL_CN[en]);
  const reps = {
    readonly_pass: '只读放行', blocked_readonly_env: '真实环境拦截', blocked_rbac: '权限拦截', revise: '驳回修正', pass: '审查通过',
    ETag: '配置版本', Runbook: '应急规范', 'builtin-runbook': '内置规范', 'yanju-mcp': '言据知识库', 'yanju-mock': '言据模拟服务',
    'HITL 审批': '人工审批', HITL: '人工审批', 'RBAC 可见工具': '角色可见工具', RBAC: '角色权限',
  };
  for (const k of Object.keys(reps)) s = s.split(k).join(reps[k]);
  s = s.replace(/状态恢复为\s*healthy/g, '状态恢复为「正常」').replace(/状态恢复为\s*critical/g, '状态恢复为「严重异常」').replace(/状态恢复为\s*degraded/g, '状态恢复为「降级」');
  s = s.replace(/（参数：\{[^}]*\}）/g, '').replace(/\{'[^}]*\}/g, '（参数已折叠）');
  return s;
}
function fmtEmbeddedTimes(text) {
  return String(text == null ? '' : text).replace(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z/g, m => fmtDateTime(m, m));
}
function failureName(k) { return FAILURE_CN[k] || k || '未知原因'; }

/* ---------- 时间显示（遵循系统设置） ---------- */
function useUtc() { return !!(state.settings && state.settings.general && state.settings.general.time_display === 'utc'); }
function parseDate(iso) { if (!iso) return null; const d = new Date(iso); return isNaN(d.getTime()) ? null : d; }
function fmtDateTime(iso, dash = '—') {
  const d = parseDate(iso); if (!d) return dash;
  if (useUtc()) {
    return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} UTC`;
  }
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}
function fmtTime(iso, dash = '—') {
  const d = parseDate(iso); if (!d) return dash;
  return useUtc() ? `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}` : `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}
function fmtShort(iso, dash = '—') {
  const d = parseDate(iso); if (!d) return dash;
  const now = new Date();
  const sameDay = useUtc()
    ? (d.getUTCFullYear() === now.getUTCFullYear() && d.getUTCMonth() === now.getUTCMonth() && d.getUTCDate() === now.getUTCDate())
    : (d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate());
  if (sameDay) return fmtTime(iso, dash);
  return useUtc()
    ? `${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}`
    : `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}
function fmtDuration(seconds) {
  let s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s} 秒`;
  if (s < 3600) return `${Math.floor(s / 60)} 分 ${s % 60} 秒`;
  if (s < 86400) return `${Math.floor(s / 3600)} 小时 ${Math.floor((s % 3600) / 60)} 分`;
  return `${Math.floor(s / 86400)} 天 ${Math.floor((s % 86400) / 3600)} 小时`;
}
function incidentDuration(inc) {
  const start = parseDate(inc.created_at); if (!start) return '—';
  let endIso = inc.resolved_at || inc.closed_at;
  if (!endIso && inc.lifecycle === 'recovered') endIso = inc.updated_at;
  const end = endIso ? parseDate(endIso) : new Date();
  return fmtDuration(((end || new Date()) - start) / 1000);
}
function remainSeconds(iso) { const d = parseDate(iso); return d ? Math.round((d.getTime() - Date.now()) / 1000) : null; }
function fmtRemain(sec) {
  if (sec === null || sec === undefined) return '—';
  if (sec <= 0) return '已过期';
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  return h > 0 ? `${pad2(h)}:${pad2(m)}:${pad2(s)}` : `${pad2(m)}:${pad2(s)}`;
}
function rangeSince(range) {
  if (!range) return '';
  const hours = { '24h': 24, '7d': 24 * 7, '30d': 24 * 30 }[range];
  if (!hours) return '';
  return new Date(Date.now() - hours * 3600 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}
function prettyJson(obj) { try { return JSON.stringify(obj, null, 2); } catch (e) { return String(obj); } }

/* ---------- API ---------- */
async function api(url, opts = {}) {
  const init = { method: opts.method || 'GET', headers: {} };
  if (opts.body !== undefined) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(opts.body); }
  let r;
  try { r = await fetch(url, init); } catch (e) { throw new Error('无法连接到值守服务，请确认服务正在运行'); }
  let data = null;
  try { data = await r.json(); } catch (e) { data = null; }
  if (!r.ok) {
    const d = data && data.detail;
    const msg = typeof d === 'string' ? d : (d && d.message ? d.message : `请求失败（HTTP ${r.status}）`);
    const err = new Error(msg); err.code = d && d.code; err.status = r.status; throw err;
  }
  return data;
}

/* ---------- 轻提示 ---------- */
let toastTimer = null;
function toast(message, kind = 'ok') {
  const el = $('#toast'); if (!el) return;
  el.textContent = message;
  el.className = 'toast show' + (kind === 'err' ? ' err' : (kind === 'ok' ? ' ok' : ''));
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'toast' + (kind === 'err' ? ' err' : (kind === 'ok' ? ' ok' : '')); }, 4600);
}

/* ---------- 状态中文与色调 ---------- */
function tone(code) {
  if (['healthy', 'executed', 'recovered', 'ok'].includes(code)) return 'ok';
  if (['slow', 'pending', 'deciding', 'recovering', 'awaiting_human', 'waiting_approval', 'observing', 'warn', 'expired', 'rejected'].includes(code)) return 'warn';
  if (['down', 'failed', 'expired_version', 'graph_state_lost', 'critical', 'danger'].includes(code)) return 'danger';
  if (['diagnosing', 'pending_triage', 'executing', 'running'].includes(code)) return 'brand';
  return 'muted';
}
function statusHtml(code, label) {
  return `<span class="status ${tone(code)}"><i class="dot"></i>${esc(label || code)}</span>`;
}
function envLabel(env) { return env === 'real' ? '真实监测' : (env === 'sandbox' ? '故障演练' : (env === 'system' ? '系统' : env || '')); }
function envText(env) { return `<span class="muted">${esc(envLabel(env))}</span>`; }

/* ---------- 趋势图（只用真实检测样本） ---------- */
function sparkline(trend) {
  if (!trend || !trend.length) return '<span class="faint">暂无数据</span>';
  const w = 74, h = 22, p = 3;
  const pts = trend.map(t => (t.latency_ms === null || t.latency_ms === undefined) ? 0 : Number(t.latency_ms));
  const max = Math.max(1, ...pts);
  const step = trend.length > 1 ? (w - p * 2) / (trend.length - 1) : 0;
  const xy = pts.map((v, i) => [trend.length > 1 ? p + i * step : w / 2, h - p - (v / max) * (h - p * 2)]);
  const line = xy.map(q => `${q[0].toFixed(1)},${q[1].toFixed(1)}`).join(' ');
  const dots = trend.map((t, i) => {
    const c = !t.ok ? 'var(--danger)' : (t.slow ? 'var(--warn)' : 'var(--ok)');
    return `<circle cx="${xy[i][0].toFixed(1)}" cy="${xy[i][1].toFixed(1)}" r="1.8" fill="${c}"/>`;
  }).join('');
  const poly = trend.length > 1 ? `<polyline points="${line}" fill="none" stroke="#AEB4C6" stroke-width="1.2" stroke-linejoin="round"/>` : '';
  return `<span class="spark" title="最近 ${trend.length} 次真实检测的响应时间"><svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-label="响应时间趋势">${poly}${dots}</svg></span>`;
}

function trendChart(samples) {
  if (!samples || !samples.length) return '<div class="empty-inline">暂无检测数据，首次检测完成后将展示真实响应时间曲线</div>';
  const w = 720, h = 190, pl = 44, pr = 16, pt = 14, pb = 28;
  const vals = samples.map(s => (s.latency_ms === null || s.latency_ms === undefined) ? 0 : Number(s.latency_ms));
  const rawMax = Math.max(1, ...vals);
  const max = Math.ceil(rawMax / 50) * 50 || 50;
  const step = samples.length > 1 ? (w - pl - pr) / (samples.length - 1) : 0;
  const xy = vals.map((v, i) => [samples.length > 1 ? pl + i * step : pl + (w - pl - pr) / 2, h - pb - (v / max) * (h - pt - pb)]);
  const line = xy.map(q => `${q[0].toFixed(1)},${q[1].toFixed(1)}`).join(' ');
  let grid = '';
  for (let k = 0; k <= 4; k++) {
    const y = pt + (h - pt - pb) * k / 4;
    const label = Math.round(max * (1 - k / 4));
    grid += `<line x1="${pl}" y1="${y.toFixed(1)}" x2="${w - pr}" y2="${y.toFixed(1)}" stroke="#E8EAF0" stroke-width="1"/><text x="${pl - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="#8C8FA1">${label}</text>`;
  }
  const poly = samples.length > 1 ? `<polyline points="${line}" fill="none" stroke="#8F96AE" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>` : '';
  const dots = samples.map((s, i) => {
    const c = !s.ok ? '#C92A46' : (s.slow ? '#B06A00' : '#1B8A5A');
    return `<circle cx="${xy[i][0].toFixed(1)}" cy="${xy[i][1].toFixed(1)}" r="${samples.length > 40 ? 2 : 2.8}" fill="${c}"><title>${esc(fmtDateTime(s.checked_at))} · ${s.ok ? (s.slow ? '缓慢' : '成功') : '失败'} · ${s.latency_ms == null ? '—' : s.latency_ms + ' ms'}</title></circle>`;
  }).join('');
  const firstLabel = fmtTime(samples[0].checked_at, '');
  const lastLabel = fmtTime(samples[samples.length - 1].checked_at, '');
  return `<div class="chart-box"><svg viewBox="0 0 ${w} ${h}" role="img" aria-label="响应时间趋势图">${grid}${poly}${dots}<text x="${pl}" y="${h - 7}" font-size="11" fill="#8C8FA1">${esc(firstLabel)}</text><text x="${w - pr}" y="${h - 7}" text-anchor="end" font-size="11" fill="#8C8FA1">${esc(lastLabel)}</text></svg></div>
    <div class="chart-legend"><span><i style="background:#1B8A5A"></i>正常响应</span><span><i style="background:#B06A00"></i>响应缓慢（超过阈值）</span><span><i style="background:#C92A46"></i>检测失败</span><span>纵轴单位：毫秒</span></div>`;
}

/* ---------- 抽屉 ---------- */
function openDrawer(innerHtml, opts = {}) {
  const root = $('#drawer-root');
  root.innerHTML = `<div class="drawer-backdrop" id="drawer-backdrop"><aside class="drawer ${opts.narrow ? 'narrow' : ''}" role="dialog" aria-modal="true" aria-label="${esc(opts.label || '详情')}">${innerHtml}</aside></div>`;
  const backdrop = $('#drawer-backdrop');
  backdrop.addEventListener('mousedown', e => { if (e.target === backdrop && opts.onClose) opts.onClose(); });
  const closeBtn = backdrop.querySelector('[data-drawer-close]');
  if (closeBtn) closeBtn.addEventListener('click', () => { if (opts.onClose) opts.onClose(); });
  return backdrop.querySelector('.drawer');
}
function closeDrawer() { const r = $('#drawer-root'); if (r) r.innerHTML = ''; }

/* ---------- 路由辅助 ---------- */
function parseHash() {
  let raw = location.hash.replace(/^#\/?/, '');
  const qi = raw.indexOf('?');
  const pathPart = qi >= 0 ? raw.slice(0, qi) : raw;
  const queryPart = qi >= 0 ? raw.slice(qi + 1) : '';
  return { segs: pathPart.split('/').filter(Boolean), params: new URLSearchParams(queryPart) };
}
function buildHash(path, params = {}) {
  const usp = new URLSearchParams();
  Object.keys(params).forEach(k => { const v = params[k]; if (v !== '' && v !== null && v !== undefined) usp.set(k, v); });
  const q = usp.toString();
  return '#/' + path + (q ? '?' + q : '');
}
function navigate(hash) { if (location.hash === hash) renderRoute(); else location.hash = hash; }
function replaceHash(hash) { history.replaceState(null, '', hash); }
function defaultHome() {
  const v = state.settings && state.settings.general && state.settings.general.home_view;
  return ['overview', 'monitor', 'incidents'].includes(v) ? v : 'overview';
}
function go(path, params) { navigate(buildHash(path, params || {})); }
function bindRowLinks(scope) {
  $$('[data-href]', scope).forEach(el => {
    el.addEventListener('click', e => {
      if (e.target.closest('a,button,input,select,textarea,details,summary')) return;
      navigate(el.dataset.href);
    });
  });
}
function actorPayload() { return { actor_role: state.role, actor_name: ROLE_NAMES[state.role] || state.role }; }
function canOperate() { return state.role !== 'intern'; }

/* ---------- 倒计时 ---------- */
function tickCountdowns() {
  $$('[data-expires]').forEach(el => {
    const sec = remainSeconds(el.dataset.expires);
    if (sec === null) return;
    el.textContent = fmtRemain(sec);
    el.classList.toggle('urgent', sec > 0 && sec <= 300);
    el.classList.toggle('expired', sec <= 0);
  });
}

/* =====================================================================
   运行概览
   ===================================================================== */
async function viewOverview(root, seq) {
  const data = await api('/api/overview');
  if (seq !== state.renderSeq) return;
  const s = data.summary;
  const summary = [
    ['监测服务', s.monitored_services, '', `${s.paused_services} 个已暂停`],
    ['正常服务', s.healthy_services, s.healthy_services > 0 ? 'ok' : '', ''],
    ['异常服务', s.abnormal_services, s.abnormal_services > 0 ? 'danger' : '', s.recovering_services ? `${s.recovering_services} 个恢复确认中` : ''],
    ['待处理事件', s.pending_incidents, s.pending_incidents > 0 ? 'danger' : '', ''],
    ['待审批', s.pending_approvals, s.pending_approvals > 0 ? 'brand' : '', ''],
  ].map(([label, value, cls, sub]) => `<div class="summary-item"><div class="s-label">${label}</div><div class="s-value ${cls}">${value}</div>${sub ? `<div class="s-sub">${esc(sub)}</div>` : ''}</div>`).join('');

  let serviceBlock;
  if (!data.services.length) {
    serviceBlock = `<div class="empty" id="overview-empty">
      <h3>还没有监测服务</h3>
      <p>添加一个健康检查地址，开始持续监测你的应用。值守会定时发起真实 HTTP 探测，连续失败时自动创建故障事件并启动只读诊断。</p>
      <div class="actions"><button class="btn primary" id="ov-add">添加服务</button><button class="btn" id="ov-drill">体验故障演练</button></div>
    </div>`;
  } else {
    const rows = data.services.map(sv => {
      const avail = sv.availability_24h === null || sv.availability_24h === undefined
        ? '<span class="faint">暂无数据</span>' : `<span class="num">${sv.availability_24h}%</span><div class="cell-sub">近 24 小时 ${sv.samples_24h} 次检测</div>`;
      const latency = sv.last_latency_ms === null || sv.last_latency_ms === undefined ? '<span class="faint">—</span>' : `<span class="num">${sv.last_latency_ms} ms</span>`;
      const last = sv.last_checked_at ? `<span class="num">${esc(fmtShort(sv.last_checked_at))}</span>` : '<span class="faint">尚未检测</span>';
      return `<tr class="clickable" data-href="#/monitor/${esc(sv.id)}">
        <td><div class="cell-strong">${esc(sv.name)}</div><div class="cell-sub">${esc(sv.env_label)}${sv.description ? ' · ' + esc(sv.description) : ''}</div></td>
        <td>${statusHtml(sv.status, sv.status_label)}</td>
        <td>${latency}</td><td>${avail}</td><td>${last}</td>
        <td>${sparkline(sv.trend)}</td>
        <td><a href="#/monitor/${esc(sv.id)}">查看</a></td></tr>`;
    }).join('');
    serviceBlock = `<div class="panel"><div class="table-wrap"><table class="data">
      <thead><tr><th>服务名称</th><th>当前状态</th><th>最近响应时间</th><th>近 24 小时可用率</th><th>最近检测时间</th><th>状态变化趋势</th><th>操作</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`;
  }

  const todo = data.todo;
  const expIds = new Set(todo.expiring_approvals.map(a => a.id));
  const ackIds = new Set(todo.awaiting_ack.map(i => i.id));
  const otherOpen = todo.open_incidents.filter(i => !ackIds.has(i.id) && !['awaiting_human'].includes(i.lifecycle));
  let todoHtml = '';
  if (todo.awaiting_ack.length) {
    todoHtml += `<div class="task-group-label">等待人工确认的诊断建议 · ${todo.awaiting_ack.length}</div>` + todo.awaiting_ack.map(i => `
      <div class="task-row" data-href="#/incidents/${esc(i.id)}"><div class="dot-wrap"><span class="dot warn"></span></div>
        <div class="task-main"><div class="task-title">${esc(i.title)}</div><div class="task-meta">${esc(i.service_name)} · ${esc(i.lifecycle_label)} · 已持续 ${esc(incidentDuration(i))}</div></div>
        <div class="task-side"><a href="#/incidents/${esc(i.id)}">查看建议</a></div></div>`).join('');
  }
  if (todo.open_incidents.length && otherOpen.length) {
    todoHtml += `<div class="task-group-label">尚未恢复的故障 · ${otherOpen.length}</div>` + otherOpen.map(i => `
      <div class="task-row" data-href="#/incidents/${esc(i.id)}"><div class="dot-wrap"><span class="dot danger"></span></div>
        <div class="task-main"><div class="task-title">${esc(i.title)}</div><div class="task-meta">${esc(i.service_name)} · ${esc(i.lifecycle_label)} · 已持续 ${esc(incidentDuration(i))}</div></div>
        <div class="task-side"><a href="#/incidents/${esc(i.id)}">查看事件</a></div></div>`).join('');
  }
  if (todo.expiring_approvals.length) {
    todoHtml += `<div class="task-group-label">即将超时的审批 · ${todo.expiring_approvals.length}</div>` + todo.expiring_approvals.map(a => `
      <div class="task-row" data-href="#/incidents/${esc(a.incident_id)}"><div class="dot-wrap"><span class="dot danger"></span></div>
        <div class="task-main"><div class="task-title">${esc(a.service_label)} · ${esc(a.tool_label)}</div><div class="task-meta">${esc(a.change_summary)}</div></div>
        <div class="task-side"><span class="countdown urgent" data-expires="${esc(a.expires_at)}">${esc(fmtRemain(remainSeconds(a.expires_at)))}</span></div></div>`).join('');
  }
  const normalPending = todo.pending_approvals.filter(a => !expIds.has(a.id));
  if (normalPending.length) {
    todoHtml += `<div class="task-group-label">待审批变更 · ${normalPending.length}</div>` + normalPending.map(a => `
      <div class="task-row" data-href="#/incidents/${esc(a.incident_id)}"><div class="dot-wrap"><span class="dot brand"></span></div>
        <div class="task-main"><div class="task-title">${esc(a.service_label)} · ${esc(a.tool_label)}</div><div class="task-meta">${esc(a.change_summary)} · 剩余 <span class="countdown" data-expires="${esc(a.expires_at)}">${esc(fmtRemain(remainSeconds(a.expires_at)))}</span></div></div>
        <div class="task-side"><a href="#/incidents/${esc(a.incident_id)}">去审批</a></div></div>`).join('');
  }
  if (!todoHtml) todoHtml = '<div class="empty-inline">当前没有需要处理的事项</div>';

  const eventsHtml = data.recent_events.length ? data.recent_events.map(ev => `
    <div class="event-row" data-href="#/incidents/${esc(ev.incident_id)}">
      <span class="event-time">${esc(fmtTime(ev.at))}</span><span class="event-dot ${esc(ev.kind)}"></span>
      <span class="event-title">${esc(ev.title)}<span class="cell-sub"> · ${esc(ev.environment_label)} · ${esc(ev.lifecycle_label)}</span></span>
      <span class="event-env">${esc(fmtShort(ev.at))}</span>
    </div>`).join('') : '<div class="empty-inline">暂无最近事件。真实故障、恢复与演练变更会出现在这里。</div>';

  root.innerHTML = `
    <div class="page-head">
      <div><h1 class="page-title">运行概览</h1></div>
      <div class="page-meta"><span>最近更新 ${esc(fmtTime(data.generated_at))}</span><button class="btn ghost sm" id="ov-refresh">刷新</button></div>
    </div>
    <div class="summary-strip">${summary}</div>
    <div class="section-head"><h2>服务运行状态<span class="sub">仅统计真实监测服务，演练数据不计入</span></h2><a href="#/monitor">查看全部</a></div>
    ${serviceBlock}
    <div class="todo-grid" style="margin-top:20px">
      <div><div class="section-head" style="margin-top:0"><h2>需要处理</h2></div><div class="list-panel">${todoHtml}</div></div>
      <div><div class="section-head" style="margin-top:0"><h2>最近事件</h2></div><div class="list-panel">${eventsHtml}</div></div>
    </div>`;
  bindRowLinks(root);
  const refresh = $('#ov-refresh'); if (refresh) refresh.addEventListener('click', () => renderRoute());
  const add = $('#ov-add'); if (add) add.addEventListener('click', () => go('monitor', { add: 1 }));
  const drill = $('#ov-drill'); if (drill) drill.addEventListener('click', () => go('drill'));
  tickCountdowns();
}

/* =====================================================================
   服务监测：列表、详情、表单抽屉
   ===================================================================== */
function serviceStatusCell(sv) { return statusHtml(sv.status, sv.status_label); }

async function viewMonitorList(root, params, seq) {
  const data = await api('/api/monitor/services');
  if (seq !== state.renderSeq) return;
  const items = data.items;
  let body;
  if (!items.length) {
    body = `<div class="empty"><h3>还没有监测服务</h3><p>添加一个健康检查地址，开始持续监测你的应用。默认每 30 秒检测一次，连续 3 次失败确认故障，连续 2 次成功确认恢复。</p>
      <div class="actions"><button class="btn primary" id="mon-add">添加服务</button></div></div>`;
  } else {
    const rows = items.map(sv => `<tr class="clickable" data-href="#/monitor/${esc(sv.id)}">
      <td><div class="cell-strong">${esc(sv.name)}</div><div class="cell-sub">${esc(sv.env_label)} · ${esc(sv.description || sv.url)}</div></td>
      <td>${serviceStatusCell(sv)}</td>
      <td>${sv.last_latency_ms == null ? '<span class="faint">—</span>' : `<span class="num">${sv.last_latency_ms} ms</span>`}</td>
      <td>${sv.availability_24h == null ? '<span class="faint">暂无数据</span>' : `<span class="num">${sv.availability_24h}%</span>`}</td>
      <td>${sv.last_checked_at ? `<span class="num">${esc(fmtShort(sv.last_checked_at))}</span>` : '<span class="faint">尚未检测</span>'}</td>
      <td><span class="num">${sv.interval_seconds} 秒</span></td>
      <td><div class="cell-actions"><a href="#/monitor/${esc(sv.id)}">查看</a><button class="link-btn" data-toggle="${esc(sv.id)}" data-enabled="${sv.enabled ? '1' : '0'}" ${canOperate() ? '' : 'disabled'}>${sv.enabled ? '暂停' : '恢复'}</button></div></td>
    </tr>`).join('');
    body = `<div class="panel"><div class="table-wrap"><table class="data">
      <thead><tr><th>服务名称</th><th>状态</th><th>最近响应时间</th><th>近 24 小时可用率</th><th>最近检测时间</th><th>检测间隔</th><th>操作</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`;
  }
  root.innerHTML = `
    <div class="page-head">
      <div><h1 class="page-title">服务监测</h1><p class="page-sub">持续检测你配置的 HTTP / HTTPS 健康检查地址，自动发现异常并创建故障事件。真实监测环境只做只读诊断，不会执行任何线上变更。</p></div>
      <div class="page-actions"><button class="btn primary" id="mon-add" ${canOperate() ? '' : 'disabled title="实习研发（只读）无权添加监测服务"'}>+ 添加服务</button></div>
    </div>
    ${!data.private_targets_allowed ? '<div class="notice warn" style="margin-bottom:12px">当前未放行本地或内网监测目标。如需监测本机/内网服务，请管理员设置环境变量 OPS_MONITOR_ALLOW_PRIVATE=1 或在 OPS_MONITOR_ALLOWED_HOSTS 中明确列出。</div>' : ''}
    ${body}`;
  bindRowLinks(root);
  const addBtn = $('#mon-add'); if (addBtn) addBtn.addEventListener('click', () => go('monitor', { add: 1 }));
  $$('[data-toggle]', root).forEach(btn => btn.addEventListener('click', async e => {
    e.stopPropagation();
    const id = btn.dataset.toggle, enabled = btn.dataset.enabled === '1';
    try {
      await api(`/api/monitor/services/${id}/${enabled ? 'pause' : 'resume'}`, { method: 'POST', body: actorPayload() });
      toast(enabled ? '已暂停该服务的监测' : '已恢复监测，将立即重新检测');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
  if (params.get('add') === '1' && canOperate()) openServiceForm(null, items, data.defaults, async () => { replaceHash('#/monitor'); toast('监测服务已添加，将立即开始首次检测'); await renderRoute(); }, async () => { replaceHash('#/monitor'); await renderRoute(); });
  const editId = params.get('edit');
  if (editId) {
    const svc = items.find(i => i.id === editId);
    if (svc) openServiceForm(svc, items, data.defaults, async () => { replaceHash('#/monitor'); toast('服务配置已保存'); await renderRoute(); }, async () => { replaceHash('#/monitor'); await renderRoute(); });
  }
}

async function viewMonitorDetail(root, id, params, seq) {
  const [detailRes, listRes] = await Promise.all([api(`/api/monitor/services/${encodeURIComponent(id)}`), api('/api/monitor/services')]);
  if (seq !== state.renderSeq) return;
  state.settings = state.settings || {};
  const sv = detailRes.service;
  const services = listRes.items || [];
  const latency = sv.latency_24h;
  const availText = sv.availability_24h == null ? '<span class="faint">暂无数据</span>' : `<span class="num">${sv.availability_24h}%</span>`;
  const checksAsc = [...(sv.recent_checks || [])].reverse();
  const recentRows = (sv.recent_checks || []).slice(0, 30).map(c => {
    const result = !c.ok ? '<span class="status danger"><i class="dot"></i>失败</span>' : (c.slow ? '<span class="status warn"><i class="dot"></i>响应缓慢</span>' : '<span class="status ok"><i class="dot"></i>成功</span>');
    return `<tr><td class="mono nowrap">${esc(fmtDateTime(c.checked_at))}</td><td>${result}</td><td class="num">${val(c.http_status)}</td><td class="num">${c.latency_ms == null ? '—' : c.latency_ms + ' ms'}</td><td>${c.failure_kind ? esc(c.failure_label || failureName(c.failure_kind)) + `<div class="cell-sub">${esc(c.error || '')}</div>` : '<span class="faint">—</span>'}</td><td class="num">${c.consecutive_failures == null ? '—' : c.consecutive_failures}</td></tr>`;
  }).join('');
  const incidents = sv.incidents || [];
  const incidentRows = incidents.length ? incidents.map(i => `<tr class="clickable" data-href="#/incidents/${esc(i.id)}"><td><div class="cell-strong">${esc(i.title)}</div><div class="cell-sub mono">${esc(i.id)}</div></td><td>${statusHtml(i.lifecycle, i.lifecycle_label)}</td><td class="mono">${esc(fmtShort(i.created_at))}</td><td class="num">${esc(incidentDuration(i))}</td><td><a href="#/incidents/${esc(i.id)}">查看事件</a></td></tr>`).join('') : '<tr><td colspan="5" class="empty-inline">该服务暂无关联故障事件</td></tr>';
  const deps = (sv.dependencies || []).map(d => (services.find(x => x.id === d) || {}).name || d);
  root.innerHTML = `
    <a class="back-link" href="#/monitor">← 服务监测</a>
    <div class="detail-head">
      <div class="detail-title-row"><h1>${esc(sv.name)}</h1>${statusHtml(sv.status, sv.status_label)}</div>
      <div class="page-sub">${esc(sv.description || '未填写服务说明')} · ${esc(sv.env_label)} · <span class="mono">${esc(sv.url)}</span></div>
      <div class="meta-row">
        <div class="meta-item"><span class="k">当前状态</span><span class="v">${esc(sv.status_label)}</span></div>
        <div class="meta-item"><span class="k">最近响应时间</span><span class="v">${sv.last_latency_ms == null ? '—' : esc(sv.last_latency_ms) + ' ms'}</span></div>
        <div class="meta-item"><span class="k">近 24 小时可用率</span><span class="v">${sv.availability_24h == null ? '暂无数据' : esc(sv.availability_24h) + '%（' + sv.samples_24h + ' 次实际检测）'}</span></div>
        <div class="meta-item"><span class="k">最近检测时间</span><span class="v">${sv.last_checked_at ? esc(fmtDateTime(sv.last_checked_at)) : '尚未检测'}</span></div>
      </div>
    </div>
    <div class="detail-layout">
      <div class="detail-main">
        <div class="detail-panel">
          <div class="block">
            <div class="block-title">响应时间趋势（近 24 小时实际检测记录）</div>
            ${trendChart(checksAsc)}
          </div>
          <div class="block">
            <div class="block-title">最近检测记录</div>
            ${(sv.recent_checks || []).length ? `<div class="table-wrap"><table class="data"><thead><tr><th>检测时间</th><th>结果</th><th>HTTP 状态码</th><th>响应时间</th><th>失败原因</th><th>连续失败</th></tr></thead><tbody>${recentRows}</tbody></table></div>` : '<div class="empty-inline">暂无检测记录，可点击右上角「立即检测」手动触发一次真实探测</div>'}
          </div>
          <div class="block">
            <div class="block-title">关联故障事件</div>
            <div class="table-wrap"><table class="data"><thead><tr><th>事件</th><th>状态</th><th>发生时间</th><th>持续时间</th><th>操作</th></tr></thead><tbody>${incidentRows}</tbody></table></div>
          </div>
        </div>
      </div>
      <aside class="detail-side">
        <div class="side-card">
          <div class="side-title">服务操作</div>
          <div class="side-actions">
            <button class="btn" id="svc-check-now">立即检测</button>
            <button class="btn" id="svc-edit" ${canOperate() ? '' : 'disabled'}>编辑</button>
          </div>
          <div class="side-actions">
            <button class="btn" id="svc-toggle" ${canOperate() ? '' : 'disabled'}>${sv.enabled ? '暂停监测' : '恢复监测'}</button>
            <button class="btn danger" id="svc-delete" ${canOperate() ? '' : 'disabled'}>删除服务</button>
          </div>
          ${canOperate() ? '' : '<div class="helper">当前身份为实习研发（只读），仅可查看与立即检测。</div>'}
        </div>
        <div class="side-card">
          <div class="side-title">服务配置</div>
          <div class="side-kv">
            <div class="row"><span class="k">所属环境</span><span class="v">${esc(sv.env_label)}</span></div>
            <div class="row"><span class="k">健康检查地址</span><span class="v mono" style="word-break:break-all">${esc(sv.url)}</span></div>
            <div class="row"><span class="k">请求方式</span><span class="v">${esc(sv.method)} · 预期 HTTP ${esc(sv.expected_status)}</span></div>
            <div class="row"><span class="k">检测间隔</span><span class="v">每 ${esc(sv.interval_seconds)} 秒</span></div>
            <div class="row"><span class="k">超时 / 告警阈值</span><span class="v">${esc(sv.timeout_ms)} ms / ${esc(sv.latency_threshold_ms)} ms</span></div>
            <div class="row"><span class="k">失败 / 恢复确认</span><span class="v">连续 ${esc(sv.failure_threshold)} 次失败 / 连续 ${esc(sv.recovery_threshold)} 次成功</span></div>
            <div class="row"><span class="k">依赖服务</span><span class="v">${deps.length ? esc(deps.join('、')) : '未配置'}</span></div>
            <div class="row"><span class="k">监测开关</span><span class="v">${sv.enabled ? '已启用' : '已暂停'}</span></div>
          </div>
        </div>
        ${sv.last_failure_kind && sv.status !== 'healthy' ? `<div class="side-card quiet">最近一次失败：${esc(sv.last_failure_label || failureName(sv.last_failure_kind))}${sv.last_error ? ' · ' + esc(sv.last_error) : ''}</div>` : ''}
      </aside>
    </div>`;
  bindRowLinks(root);
  const checkBtn = $('#svc-check-now');
  if (checkBtn) checkBtn.addEventListener('click', async () => {
    checkBtn.disabled = true; checkBtn.textContent = '检测中…';
    try {
      const r = await api(`/api/monitor/services/${encodeURIComponent(sv.id)}/check-now`, { method: 'POST' });
      const c = r.check;
      toast(c.ok ? (c.slow ? `检测成功但响应缓慢：${c.latency_ms} ms` : `检测成功：HTTP ${c.http_status} · ${c.latency_ms} ms`) : `检测失败：${c.failure_label || failureName(c.failure_kind)}`, c.ok ? 'ok' : 'err');
      await renderRoute();
    } catch (e) { toast(e.message, 'err'); checkBtn.disabled = false; checkBtn.textContent = '立即检测'; }
  });
  const editBtn = $('#svc-edit'); if (editBtn) editBtn.addEventListener('click', () => go(`monitor/${sv.id}`, { edit: 1 }));
  const toggleBtn = $('#svc-toggle'); if (toggleBtn) toggleBtn.addEventListener('click', async () => {
    try {
      await api(`/api/monitor/services/${encodeURIComponent(sv.id)}/${sv.enabled ? 'pause' : 'resume'}`, { method: 'POST', body: actorPayload() });
      toast(sv.enabled ? '已暂停该服务的监测' : '已恢复监测，将重新开始检测');
      await renderRoute();
    } catch (e) { toast(e.message, 'err'); }
  });
  const delBtn = $('#svc-delete'); if (delBtn) delBtn.addEventListener('click', async () => {
    if (!window.confirm(`确定删除监测服务「${sv.name}」吗？检测记录会一并删除，已产生的故障事件与审计会保留。`)) return;
    try {
      const q = new URLSearchParams(actorPayload()).toString();
      await api(`/api/monitor/services/${encodeURIComponent(sv.id)}?${q}`, { method: 'DELETE' });
      toast('监测服务已删除'); navigate('#/monitor');
    } catch (e) { toast(e.message, 'err'); }
  });
  if (params.get('edit') === '1' && canOperate()) {
    openServiceForm(sv, services, listRes.defaults, async () => { replaceHash(`#/monitor/${sv.id}`); toast('服务配置已保存'); await renderRoute(); }, async () => { replaceHash(`#/monitor/${sv.id}`); await renderRoute(); });
  }
}

function openServiceForm(svc, allServices, defaults, onSaved, onClose) {
  const editing = !!svc;
  const d = defaults || {};
  const s = svc || {
    name: '', description: '', env_label: '生产', url: '', method: 'GET', expected_status: 200,
    interval_seconds: d.interval_seconds || 30, timeout_ms: d.timeout_ms || 5000,
    latency_threshold_ms: d.latency_threshold_ms || 800, failure_threshold: d.failure_threshold || 3,
    recovery_threshold: d.recovery_threshold || 2, enabled: true, dependencies: [],
  };
  const envs = ['生产', '预发', '测试', '开发'];
  const depItems = (allServices || []).filter(x => !svc || x.id !== svc.id);
  const depsHtml = depItems.length ? depItems.map(x => `<label class="check"><input type="checkbox" name="svc-dep" value="${esc(x.id)}" ${(s.dependencies || []).includes(x.id) ? 'checked' : ''}/>${esc(x.name)}</label>`).join('') : '<span class="faint">暂无其他监测服务可配置为依赖</span>';
  const html = `
    <div class="drawer-head"><div><h2>${editing ? '编辑监测服务' : '添加监测服务'}</h2><div class="drawer-sub">${editing ? '修改探测配置后会重新评估服务状态，历史检测记录保留' : '保存后后台将按检测间隔持续发起真实 HTTP 探测'}</div></div><button class="icon-btn" data-drawer-close aria-label="关闭">×</button></div>
    <div class="drawer-body" id="svc-form">
      <div class="form-section-title">基本信息</div>
      <div class="field-row">
        <div class="field"><label for="svc-name">服务名称<span class="req">*</span></label><input type="text" id="svc-name" maxlength="60" value="${esc(s.name)}" placeholder="例如：订单服务"/></div>
        <div class="field"><label for="svc-env">所属环境</label><select id="svc-env">${envs.map(e => `<option value="${e}" ${e === s.env_label ? 'selected' : ''}>${e}</option>`).join('')}</select></div>
      </div>
      <div class="field"><label for="svc-desc">服务说明</label><input type="text" id="svc-desc" maxlength="200" value="${esc(s.description || '')}" placeholder="可选，例如：负责下单与订单查询"/></div>
      <div class="form-section-title">健康检查</div>
      <div class="field"><label for="svc-url">健康检查 URL<span class="req">*</span></label><input type="url" id="svc-url" value="${esc(s.url)}" placeholder="https://your-service.example/health"/><div class="hint">只支持 http:// 或 https://，不跟随重定向，不发送任何凭据；本地与内网地址需管理员显式放行。</div></div>
      <div class="field-row three">
        <div class="field"><label for="svc-method">请求方式</label><select id="svc-method"><option value="GET" ${s.method === 'GET' ? 'selected' : ''}>GET</option><option value="HEAD" ${s.method === 'HEAD' ? 'selected' : ''}>HEAD</option></select></div>
        <div class="field"><label for="svc-expected">预期 HTTP 状态码</label><input type="number" id="svc-expected" min="100" max="599" value="${esc(s.expected_status)}"/></div>
        <div class="field"><label for="svc-interval">检测间隔（秒）</label><input type="number" id="svc-interval" min="1" max="3600" value="${esc(s.interval_seconds)}"/></div>
      </div>
      <div class="field-row three">
        <div class="field"><label for="svc-timeout">请求超时时间（毫秒）</label><input type="number" id="svc-timeout" min="100" max="60000" value="${esc(s.timeout_ms)}"/></div>
        <div class="field"><label for="svc-latency">响应时间告警阈值（毫秒）</label><input type="number" id="svc-latency" min="50" max="60000" value="${esc(s.latency_threshold_ms)}"/></div>
        <div class="field"></div>
      </div>
      <div class="form-section-title">异常与恢复判定</div>
      <div class="field-row">
        <div class="field"><label for="svc-fail">连续失败确认次数</label><input type="number" id="svc-fail" min="1" max="10" value="${esc(s.failure_threshold)}"/><div class="hint">连续失败达到该次数后判定为异常并创建事件</div></div>
        <div class="field"><label for="svc-recover">连续恢复确认次数</label><input type="number" id="svc-recover" min="1" max="10" value="${esc(s.recovery_threshold)}"/><div class="hint">异常后连续成功达到该次数才确认恢复</div></div>
      </div>
      <div class="form-section-title">依赖与开关</div>
      <div class="field"><span class="field-label">依赖服务（可选，仅用于拓扑分析）</span><div class="deps-box">${depsHtml}</div><div class="hint">只按你明确配置的依赖关系分析影响范围，系统不会凭空推断不存在的依赖。</div></div>
      <div class="field"><label class="check"><input type="checkbox" id="svc-enabled" ${s.enabled ? 'checked' : ''}/>启用监测（取消勾选则保存为已暂停）</label></div>
      <div id="svc-form-error"></div>
      <div id="svc-test-result"></div>
      <div class="drawer-foot">
        <button class="btn" id="svc-test-btn" type="button">测试连接</button>
        <button class="btn primary" id="svc-save-btn" type="button">保存服务</button>
        <button class="btn ghost" id="svc-cancel-btn" type="button">取消</button>
      </div>
    </div>`;
  const drawer = openDrawer(html, { label: editing ? '编辑监测服务' : '添加监测服务', onClose });
  const gather = () => {
    const v = idm => { const el = drawer.querySelector('#' + idm); return el ? el.value.trim() : ''; };
    return {
      name: v('svc-name'), description: v('svc-desc'), env_label: v('svc-env'), url: v('svc-url'), method: v('svc-method'),
      expected_status: v('svc-expected') === '' ? '' : Number(v('svc-expected')),
      interval_seconds: v('svc-interval') === '' ? '' : Number(v('svc-interval')),
      timeout_ms: v('svc-timeout') === '' ? '' : Number(v('svc-timeout')),
      latency_threshold_ms: v('svc-latency') === '' ? '' : Number(v('svc-latency')),
      failure_threshold: v('svc-fail') === '' ? '' : Number(v('svc-fail')),
      recovery_threshold: v('svc-recover') === '' ? '' : Number(v('svc-recover')),
      enabled: drawer.querySelector('#svc-enabled').checked,
      dependencies: Array.from(drawer.querySelectorAll('input[name="svc-dep"]:checked')).map(x => x.value),
    };
  };
  const errBox = drawer.querySelector('#svc-form-error');
  const resBox = drawer.querySelector('#svc-test-result');
  const testBtn = drawer.querySelector('#svc-test-btn');
  const saveBtn = drawer.querySelector('#svc-save-btn');
  const cancelBtn = drawer.querySelector('#svc-cancel-btn');
  cancelBtn.addEventListener('click', () => { if (onClose) onClose(); });
  testBtn.addEventListener('click', async () => {
    errBox.innerHTML = ''; resBox.innerHTML = '<div class="test-result info">正在发起一次真实 HTTP 探测…</div>';
    testBtn.disabled = true;
    try {
      const res = await api('/api/monitor/test-connection', { method: 'POST', body: gather() });
      if (res.ok) {
        resBox.innerHTML = `<div class="test-result ok">连接成功 · HTTP ${esc(res.http_status)} · 响应时间 ${esc(res.latency_ms)} ms</div>`;
      } else {
        resBox.innerHTML = `<div class="test-result err">连接失败 · ${esc(failureName(res.failure_kind))}${res.http_status ? ` · HTTP ${esc(res.http_status)}` : ''}${res.latency_ms != null ? ` · 耗时 ${esc(res.latency_ms)} ms` : ''}<br>${esc(res.error || '')}</div>`;
      }
    } catch (e) {
      resBox.innerHTML = '';
      errBox.innerHTML = `<div class="error-box">${esc(e.message)}</div>`;
    } finally { testBtn.disabled = false; }
  });
  saveBtn.addEventListener('click', async () => {
    errBox.innerHTML = '';
    const payload = gather();
    if (!payload.name) { errBox.innerHTML = '<div class="error-box">请填写服务名称</div>'; drawer.querySelector('#svc-name').focus(); return; }
    if (!payload.url) { errBox.innerHTML = '<div class="error-box">请填写健康检查地址</div>'; drawer.querySelector('#svc-url').focus(); return; }
    saveBtn.disabled = true; saveBtn.textContent = '保存中…';
    try {
      const body = { ...payload, ...actorPayload() };
      if (editing) await api(`/api/monitor/services/${encodeURIComponent(svc.id)}`, { method: 'PUT', body });
      else await api('/api/monitor/services', { method: 'POST', body });
      if (onSaved) await onSaved();
    } catch (e) {
      errBox.innerHTML = `<div class="error-box">${esc(e.message)}</div>`;
      saveBtn.disabled = false; saveBtn.textContent = '保存服务';
    }
  });
}
