/* 值守 OpsCopilot v2.0 · 故障事件列表、独立事件详情、变更审批中心 */
'use strict';

const RAW_SERVICE_STATUS = { healthy: '正常', degraded: '降级', critical: '严重异常' };
const EDGE_LABELS = { pending: '待排查', diagnosing: '排查中', awaiting_human: '待人工处理', waiting_approval: '等待审批', executing: '执行中', observing: '观察恢复', recovered: '已恢复', closed: '已关闭', failed: '处理失败' };

function paramsToObj(params) {
  const out = {};
  for (const [k, v] of params.entries()) if (v !== '') out[k] = v;
  return out;
}
function rawServiceStatus(code) { return RAW_SERVICE_STATUS[code] || code || '—'; }
function edgeLabel(code) { return EDGE_LABELS[code] || code || '—'; }

/* =====================================================================
   故障事件列表
   ===================================================================== */
async function viewIncidentList(root, params, seq) {
  const [mf, mon] = await Promise.all([
    api('/api/incidents?' + new URLSearchParams(Object.assign({ limit: '200' }, {
      lifecycle: params.get('lifecycle') || '', environment: params.get('environment') || '',
      service: params.get('service') || '', since: rangeSince(params.get('range') || ''),
    })).toString()),
    api('/api/monitor/services'),
  ]);
  if (seq !== state.renderSeq) return;
  const items = mf.items || [];
  const svcOptions = [`<option value="">全部服务</option>`]
    .concat((mon.items || []).map(s => `<option value="${esc(s.id)}" ${params.get('service') === s.id ? 'selected' : ''}>${esc(s.name)}（真实监测）</option>`))
    .concat(Object.keys(SERVICE_CN).map(k => `<option value="${esc(k)}" ${params.get('service') === k ? 'selected' : ''}>${esc(SERVICE_CN[k])}（演练）</option>`)).join('');
  const lifecycleOpts = LIFECYCLE_OPTIONS.map(([v, l]) => `<option value="${v}" ${params.get('lifecycle') === v ? 'selected' : ''}>${l}</option>`).join('');
  const envOpts = [['', '全部环境'], ['real', '真实监测'], ['sandbox', '故障演练']].map(([v, l]) => `<option value="${v}" ${params.get('environment') === v ? 'selected' : ''}>${l}</option>`).join('');
  const rangeOpts = RANGE_OPTIONS.map(([v, l]) => `<option value="${v}" ${(params.get('range') || '') === v ? 'selected' : ''}>${l}</option>`).join('');
  const hasFilter = ['lifecycle', 'environment', 'service', 'range'].some(k => params.get(k));
  let body;
  if (!items.length) {
    body = `<div class="empty"><h3>${hasFilter ? '没有符合条件的故障事件' : '还没有故障事件'}</h3><p>${hasFilter ? '可以调整筛选条件，或清空筛选查看全部事件。' : '真实监测服务连续检测失败会自动创建事件并启动只读诊断；你也可以在故障演练中触发模拟故障来体验完整流程。'}</p><div class="actions">${hasFilter ? '<button class="btn" id="inc-clear">清空筛选</button>' : '<a class="btn primary" href="#/monitor?add=1">添加监测服务</a><a class="btn" href="#/drill">体验故障演练</a>'}</div></div>`;
  } else {
    const rows = items.map(i => `<tr class="clickable" data-href="#/incidents/${esc(i.id)}">
      <td><span class="mono">${esc(i.id)}</span></td>
      <td><div class="cell-strong">${esc(i.title)}</div><div class="cell-sub">${esc(i.environment_label)} · ${esc(i.root_service)}</div></td>
      <td><span class="severity-${esc(i.severity || 'none')}">${esc(i.severity_label || '未分级')}</span></td>
      <td>${esc(i.service_name || '—')}</td>
      <td>${envText(i.environment)}</td>
      <td>${statusHtml(i.lifecycle, i.lifecycle_label)}</td>
      <td class="mono nowrap">${esc(fmtShort(i.created_at))}</td>
      <td class="num nowrap">${esc(incidentDuration(i))}</td>
      <td>${esc(i.owner || '—')}</td></tr>`).join('');
    body = `<div class="panel"><div class="table-wrap"><table class="data">
      <thead><tr><th>事件编号</th><th>事件标题</th><th>严重等级</th><th>关联服务</th><th>来源环境</th><th>当前状态</th><th>发生时间</th><th>持续时间</th><th>负责人</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>`;
  }
  root.innerHTML = `
    <div class="page-head"><div><h1 class="page-title">故障事件</h1><p class="page-sub">统一管理真实监测自动发现的故障与故障演练产生的事件。审批状态与事件状态分开管理：审批被拒绝，不代表服务故障已经恢复。</p></div><div class="page-meta"><span>共 ${items.length} 条</span></div></div>
    <div class="filters">
      <div class="field"><label for="flt-lifecycle">当前状态</label><select id="flt-lifecycle">${lifecycleOpts}</select></div>
      <div class="field"><label for="flt-environment">来源环境</label><select id="flt-environment">${envOpts}</select></div>
      <div class="field" style="flex-basis:200px"><label for="flt-service">关联服务</label><select id="flt-service">${svcOptions}</select></div>
      <div class="field"><label for="flt-range">发生时间</label><select id="flt-range">${rangeOpts}</select></div>
      <div class="spacer"></div>
      ${hasFilter ? '<button class="btn ghost sm" id="inc-clear-2">清空筛选</button>' : ''}
    </div>
    ${body}`;
  bindRowLinks(root);
  const apply = () => {
    const obj = paramsToObj(params);
    obj.lifecycle = $('#flt-lifecycle').value; obj.environment = $('#flt-environment').value; obj.service = $('#flt-service').value; obj.range = $('#flt-range').value;
    ['lifecycle', 'environment', 'service', 'range'].forEach(k => { if (!obj[k]) delete obj[k]; });
    navigate(buildHash('incidents', obj));
  };
  ['flt-lifecycle', 'flt-environment', 'flt-service', 'flt-range'].forEach(id => { const el = $('#' + id); if (el) el.addEventListener('change', apply); });
  ['inc-clear', 'inc-clear-2'].forEach(id => { const b = $('#' + id); if (b) b.addEventListener('click', () => navigate('#/incidents')); });
}

/* =====================================================================
   事件详情：公共辅助
   ===================================================================== */
function runbookHtml(rb) {
  if (!rb || (!rb.text && !rb.title)) return '<div class="helper">未检索到相关规范</div>';
  const isMcp = rb.source === 'yanju-mcp';
  const cites = (rb.citations || []).slice(0, 2).map(c => `${c.doc_id || c.id || ''}${c.version ? ' · ' + c.version : ''}`).filter(Boolean).join(' ／ ');
  return `<div class="runbook-box ${rb.degraded ? 'degraded' : ''}">
    <div class="runbook-head"><span class="runbook-src ${isMcp ? '' : 'builtin'}">${isMcp ? '言据 MCP' : '内置规范'}</span><span class="runbook-title">${esc(rb.title || '应急规范')}</span>${cites ? `<span class="helper">${esc(cites)}</span>` : ''}${rb.reference_only || !isMcp && rb.degraded ? '' : ''}</div>
    ${rb.degraded ? `<div class="helper" style="margin-bottom:4px">言据知识库不可达，已降级使用内置规范：${esc(rb.degrade_reason || '')}</div>` : ''}
    <div class="runbook-text">${esc(rb.text || '')}</div>
  </div>`;
}

function keyEvidenceHtml(inc) {
  const ev = inc.evidence || {};
  if (inc.environment === 'real') {
    const findings = (((ev.real || {}).observations || {}).findings) || [];
    if (!findings.length) return '<div class="helper">暂无结构化证据</div>';
    return `<div class="kv-list">${findings.map(f => `<div class="kv-row"><span class="k">${esc(f.label)}</span><span class="v">${esc(fmtEmbeddedTimes(f.value))}</span></div>`).join('')}</div>`;
  }
  const rootKey = inc.root_service_key || inc.service_raw || '';
  const alertKey = inc.alert_service_key || inc.alert_service || '';
  const m = (ev.metrics || {})[rootKey] || (ev.metrics || {})[alertKey] || {};
  const rows = [];
  rows.push(['告警服务', svcName(alertKey)]);
  rows.push(['根因服务', svcName(rootKey)]);
  if (m.error_rate_pct !== undefined && m.error_rate_pct !== null) rows.push(['错误率', `${m.error_rate_pct}%`]);
  if (m.p99_ms !== undefined && m.p99_ms !== null) rows.push(['P99 延迟', `${m.p99_ms} ms`]);
  if (m.current_version) rows.push([inc.proposed_action === 'rollback_release' ? '可疑版本' : '当前版本', String(m.current_version)]);
  if (m.qps !== undefined && m.qps !== null) rows.push(['当前 QPS', String(m.qps)]);
  return `<div class="kv-list">${rows.map(([k, v]) => `<div class="kv-row"><span class="k">${esc(k)}</span><span class="v">${esc(v)}</span></div>`).join('')}</div>`;
}

function suggestionHtml(inc) {
  const ev = inc.evidence || {};
  if (inc.environment === 'real') {
    const suggestions = ev.suggestions || (inc.result && inc.result.suggestions) || [];
    return `<ul class="suggest-list">${suggestions.map(s => `<li>${esc(s)}</li>`).join('') || '<li>暂无处置建议</li>'}</ul>
      <div class="helper" style="margin-top:8px">真实监测环境仅提供只读建议与人工处置入口，不会自动执行任何变更。</div>`;
  }
  const apr = inc.approval;
  if (!apr) {
    return `<p class="diag-text" style="font-size:13.5px">本次事件仅输出只读诊断结论，未发起任何变更审批。</p>`;
  }
  let note = '';
  if (apr.category === 'pending') note = '等待值班人员人工审批；批准后由受控执行专家执行并自动复检指标。';
  else if (apr.category === 'executed') note = '该变更已由人工批准并执行完成，指标复检结果见「执行记录」。';
  else if (apr.category === 'rejected') note = '该变更已被人工拒绝，服务故障仍未因此恢复，需要继续人工处置。';
  else if (apr.category === 'version_conflict') note = '审批等待期间目标服务配置版本发生变化，旧审批已被硬拦截，未执行任何变更。';
  else if (apr.category === 'expired') note = '审批单超过有效期自动作废，未执行任何变更。';
  else note = '该审批单已失效，未执行任何变更。';
  return `<p class="diag-text" style="font-size:13.5px">${esc(apr.tool_label)}：${esc(apr.service_label)}，${esc(apr.change_summary)}。${esc(note)}</p>`;
}

function timelineHtml(inc) {
  const steps = inc.timeline || [];
  if (!steps.length) return '<div class="helper">暂无轨迹</div>';
  return `<div class="timeline">${steps.map(s => {
    const txt = `${s.node_label || ''} ${s.summary || ''}`;
    let cls = '';
    if (s.node === 'monitor' || s.node === 'commander_triage' || s.node === 'blackboard_merge') cls = 'brand';
    if (s.node === 'red_team_agent') cls = /驳回|拦截/.test(txt) ? 'warn' : 'good';
    if (s.node === 'approval_gate') cls = 'warn';
    if (s.node === 'execute_action') cls = /拒绝|拦截|失败/.test(txt) ? 'bad' : 'good';
    if (s.node === 'finish_readonly') cls = 'good';
    return `<div class="tl-row ${cls}"><span class="tl-dot"></span><div class="tl-body"><div class="tl-top"><span class="tl-label">${esc(s.node_label || s.node)}</span>${s.at ? `<span class="tl-ms">${esc(fmtTime(s.at))}</span>` : (s.ms ? `<span class="tl-ms">${esc(s.ms)} ms</span>` : '')}</div><div class="tl-text">${esc(s.summary || '')}</div></div></div>`;
  }).join('')}</div>`;
}

function notesHtml(inc) {
  const notes = inc.notes || [];
  if (!notes.length) return '';
  return `<div class="block"><div class="block-title">处理记录</div><div class="notes-list">${notes.map(n => `<div class="note-row"><div class="note-meta">${esc(n.actor || '值班人员')} · ${esc(fmtDateTime(n.at))} · ${n.kind === 'ack' ? '确认事件' : (n.kind === 'close' ? '归档' : '补充说明')}</div>${esc(n.note || '')}</div>`).join('')}</div></div>`;
}

function safetyBriefHtml(inc) {
  const meta = inc.war_room_meta || {};
  const msgs = inc.war_room_view || [];
  const rounds = Number(meta.debate_rounds || 0);
  const verdict = meta.red_team_verdict || '';
  if (inc.environment === 'real') return '';
  if (rounds > 0) {
    const rejectMsg = msgs.find(m => (m.agent_id === 'red_team' || m.team === 'red') && m.verdict === 'revise');
    const summary = rejectMsg
      ? rejectMsg.content.replace(/^【[^】]+】\s*/, '')
      : `安全红队拦截了首轮风险方案并推动蓝方完成 ${rounds} 轮纠偏。`;
    return `<div class="block"><div class="block-title">安全审查关键纠偏</div>
      <div class="notice warn">${esc(summary)} <a href="#/incidents/${esc(inc.id)}?tab=safety" style="margin-left:6px;white-space:nowrap">查看两轮审查详情 →</a></div></div>`;
  }
  if (verdict === 'blocked_rbac') {
    return `<div class="block"><div class="block-title">安全审查拦截</div>
      <div class="notice warn">安全红队已按角色权限红线拦截高危写操作，当前仅输出只读报告。<a href="#/incidents/${esc(inc.id)}?tab=safety" style="margin-left:6px;white-space:nowrap">查看审查记录 →</a></div></div>`;
  }
  return '';
}

function tabOverview(inc) {
  const steps = inc.timeline || [];
  return `<div class="detail-panel">
    <div class="block"><div class="block-title">诊断结论</div><div class="diag-text">${esc(inc.diagnosis_label || inc.diagnosis || '诊断尚未完成')}</div></div>
    <div class="block"><div class="block-title">关键证据</div>${keyEvidenceHtml(inc)}</div>
    <div class="block"><div class="block-title">建议处理</div>${suggestionHtml(inc)}</div>
    ${safetyBriefHtml(inc)}
    ${notesHtml(inc)}
    ${steps.length ? `<div class="block"><details class="raw"><summary>查看事件时间线（${steps.length} 步）</summary><div style="margin-top:10px">${timelineHtml(inc)}</div></details></div>` : ''}
  </div>`;
}

/* ---------- 排查证据 ---------- */
function metricsTableHtml(ev, inc) {
  const metrics = ev.metrics || {};
  const keys = Object.keys(metrics);
  if (!keys.length) return '';
  const rows = keys.map(k => {
    const m = metrics[k] || {};
    return `<tr><td><b>${esc(svcName(k))}</b><div class="cell-sub mono">${esc(k)}</div></td><td>${esc(rawServiceStatus(m.status))}</td><td class="num">${m.error_rate_pct != null ? esc(m.error_rate_pct) + '%' : '—'}</td><td class="num">${m.p99_ms != null ? esc(m.p99_ms) + ' ms' : '—'}</td><td class="num">${val(m.qps)}</td><td class="num">${m.cpu_pct != null ? esc(m.cpu_pct) + '%' : '—'}</td><td class="num">${m.db_conn_pct != null ? esc(m.db_conn_pct) + '%' : '—'}</td><td class="mono">${esc(val(m.current_version))}</td></tr>`;
  }).join('');
  return `<div><div class="sub-title">服务指标</div><div class="table-wrap"><table class="mini-table"><thead><tr><th>服务</th><th>状态</th><th>错误率</th><th>P99</th><th>QPS</th><th>CPU</th><th>连接池</th><th>版本</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
}

function logsHtml(ev, inc) {
  const logs = ev.logs || {};
  const rootKey = inc.root_service_key || inc.alert_service_key || '';
  const keys = Object.keys(logs);
  const lines = [];
  keys.forEach(k => {
    (logs[k] || []).forEach(l => { if (['ERROR', 'WARN'].includes(String(l.level || '').toUpperCase())) lines.push({ svc: k, level: l.level, msg: l.msg }); });
  });
  const pick = lines.filter(l => l.svc === rootKey).slice(0, 4);
  const chosen = pick.length ? pick : lines.slice(0, 4);
  if (!chosen.length) return '';
  return `<div><div class="sub-title">异常日志（展开的证据原文）</div><div class="log-lines">${chosen.map(l => `<div class="log-line ${esc(String(l.level || '').toUpperCase())}"><span class="lv">${esc(l.level)}</span><span class="muted mono">${esc(l.svc)}</span> ${esc(l.msg)}</div>`).join('')}</div></div>`;
}

function realRecentChecksHtml(real) {
  const recent = real.recent || [];
  if (!recent.length) return '';
  const rows = recent.slice(0, 8).map(c => `<tr><td class="mono nowrap">${esc(fmtShort(c.checked_at))}</td><td>${!c.ok ? '<span class="status danger"><i class="dot"></i>失败</span>' : (c.slow ? '<span class="status warn"><i class="dot"></i>缓慢</span>' : '<span class="status ok"><i class="dot"></i>成功</span>')}</td><td class="num">${val(c.http_status)}</td><td class="num">${c.latency_ms == null ? '—' : esc(c.latency_ms) + ' ms'}</td><td>${c.failure_kind ? esc(c.failure_label || failureName(c.failure_kind)) : '—'}</td></tr>`).join('');
  return `<div><div class="sub-title">真实检测记录（最近 ${recent.length} 次中的前 ${Math.min(8, recent.length)} 次）</div><div class="table-wrap"><table class="mini-table"><thead><tr><th>检测时间</th><th>结果</th><th>状态码</th><th>响应时间</th><th>失败原因</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
}

function toolsLine(msg, inc) {
  const used = (msg && msg.tools) || [];
  const white = inc.visible_tools_labels || [];
  return `<div class="mini-facts">
    <div class="mf"><span class="k">本次使用工具</span><span class="v"><div class="tag-list">${used.map(t => `<span class="tag">${esc(t)}</span>`).join('') || '—'}</div></span></div>
    <div class="mf"><span class="k">角色可用工具白名单</span><span class="v"><div class="tag-list">${white.map(t => `<span class="tag">${esc(t)}</span>`).join('') || '—'}</div></span></div>
  </div>`;
}

function tabEvidence(inc) {
  const ev = inc.evidence || {};
  const msgs = inc.war_room_view || [];
  const meta = inc.war_room_meta || {};
  const stats = ev.parallel_stats || {};
  const dispatch = meta.dispatched_agents || [];
  const agentMap = { observability_agent: 'observability', change_runbook_agent: 'change_runbook', topology_agent: 'topology' };
  const roleDesc = { observability: '分析服务指标、真实检测记录与日志，提取量化症状', change_runbook: '分析近期发布记录并检索企业应急规范', topology: '按已配置依赖关系追踪影响范围' };
  const idxMap = { observability: '01', change_runbook: '02', topology: '03' };
  let items = '';
  let n = 0;
  dispatch.forEach(node => {
    const aid = agentMap[node]; if (!aid) return;
    const msg = msgs.find(m => m.agent_id === aid && m.phase === 'investigate');
    if (!msg) return;
    n += 1;
    let body = '';
    let raw = {};
    if (aid === 'observability') {
      if (inc.environment === 'real') {
        const real = ev.real || {};
        const findings = ((real.observations || {}).findings) || [];
        body += `<div class="mini-facts">${findings.map(f => `<div class="mf"><span class="k">${esc(f.label)}</span><span class="v">${esc(fmtEmbeddedTimes(f.value))}</span></div>`).join('')}</div>`;
        body += realRecentChecksHtml(real);
        raw = { observations: real.observations, recent: real.recent, window: real.window, streak: real.streak };
      } else {
        body += metricsTableHtml(ev, inc);
        body += logsHtml(ev, inc);
        raw = { metrics: ev.metrics, logs: ev.logs };
      }
    } else if (aid === 'change_runbook') {
      if (inc.environment === 'real') {
        body += `<div class="helper" style="margin-bottom:7px">${esc(((ev.change || {}).reason) || '真实监测环境尚未接入发布系统，缺少发布记录。')}</div>`;
      } else {
        const deps = (ev.deployments || {});
        const blocks = Object.keys(deps).map(svc => {
          const list = deps[svc] || [];
          if (!list.length) return '';
          return `<div><div class="sub-title">${esc(svcName(svc))} · 发布记录</div><div class="deploy-list">${list.slice(0, 3).map(d => `<div class="deploy-row"><span class="ver">${esc(d.version || '')}</span><span>${esc(d.note || '')}</span><span class="muted">${esc(d.author || '')}${d.commit ? ' · ' + esc(d.commit) : ''}</span><span class="muted mono">${esc(fmtShort(d.at))}</span></div>`).join('')}</div></div>`;
        }).join('');
        body += blocks || '<div class="helper">未发现发布记录</div>';
      }
      body += `<div><div class="sub-title">规范依据${inc.environment === 'real' ? '（仅作应急参考）' : ''}</div>${runbookHtml(ev.runbook || {})}</div>`;
      raw = inc.environment === 'real' ? { change: ev.change, runbook: ev.runbook } : { deployments: ev.deployments, runbook: ev.runbook };
    } else if (aid === 'topology') {
      const topo = ev.topology || {};
      if (inc.environment === 'real') {
        const deps = topo.dependencies || [];
        body += `<div class="helper" style="margin-bottom:7px">${esc(topo.note || '未配置依赖关系')}</div>`;
        if (deps.length) body += `<div class="table-wrap"><table class="mini-table"><thead><tr><th>已配置依赖服务</th><th>当前状态</th><th>最近响应时间</th><th>最近检测时间</th></tr></thead><tbody>${deps.map(d => `<tr><td>${esc(d.name)}</td><td>${statusHtml(d.status, d.status_label)}</td><td class="num">${d.last_latency_ms != null ? esc(d.last_latency_ms) + ' ms' : '—'}</td><td class="mono">${esc(d.last_checked_at ? fmtShort(d.last_checked_at) : '—')}</td></tr>`).join('')}</tbody></table></div>`;
        raw = topo;
      } else {
        const chain = topo.chain || [];
        body += `<div class="topology-flow">${chain.map((x, i) => `${i ? '<span class="arrow">→</span>' : ''}<span class="node">${esc(svcName(x))}</span>`).join('')}</div>`;
        body += `<div class="helper" style="margin-top:6px">追踪结论根因服务：${esc(svcName(topo.suspected_root || inc.root_service_key))}</div>`;
        raw = topo;
      }
    }
    body += `<div><div class="sub-title">工具使用与权限隔离</div>${toolsLine(msg, inc)}</div>`;
    body += `<details class="raw"><summary>查看本专家的原始返回值</summary><pre>${esc(prettyJson(raw))}</pre></details>`;
    items += `<details class="expert">
      <summary><span class="expert-idx">${idxMap[aid] || String(n).padStart(2, '0')}</span>
        <div class="expert-head"><div class="expert-name">${esc(msg.agent_name)}<span class="expert-role">${esc(roleDesc[aid] || '')}</span></div><div class="expert-summary">${esc(msg.content)}</div></div>
        <span class="expert-toggle"></span></summary>
      <div class="expert-body">${body}</div></details>`;
  });
  if (!items) items = '<div class="empty-inline">暂无专家取证记录</div>';
  const planner = ((ev.planner || {}).source) || '';
  const plannerLabel = inc.environment === 'real' ? '真实证据只读规则' : (planner.startsWith('llm') ? `大模型诊断（${planner.slice(4)}）` : (planner === 'rule_fallback' ? '离线规则诊断（模型调用失败后降级）' : '离线规则诊断'));
  return `<div class="evidence-top">
      <span class="big">${stats.agents_dispatched || dispatch.length} 路专家并行排查</span>
      <span class="meta">估算串行 ${stats.serial_est_ms != null ? esc(stats.serial_est_ms) + ' ms' : '—'} / 实际并行 ${stats.parallel_actual_ms != null ? esc(stats.parallel_actual_ms) + ' ms' : '—'}</span>
      <span class="meta">${inc.environment === 'real' ? '真实 HTTP 探测证据 · 只读' : '演练环境模拟证据'}</span>
      <span class="meta">诊断方式：${esc(plannerLabel)}</span>
    </div>
    <div class="expert-list">${items}</div>
    <div class="helper" style="margin-top:10px">专家只读取证：指挥官按案情分诊，观测、变更与规范、拓扑专家并行收集证据并写入共享黑板；任何专家都不持有写工具。</div>`;
}

/* ---------- 安全审查 ---------- */
function tabSafety(inc) {
  const msgs = (inc.war_room_view || []).filter(m => m.team === 'proposer' || m.team === 'red_team' || m.agent_id === 'proposer' || m.agent_id === 'red_team');
  if (!msgs.length) return '<div class="detail-panel"><div class="empty-inline">暂无红蓝审查记录</div></div>';
  let round = 0;
  const rows = msgs.map(m => {
    const isRed = m.agent_id === 'red_team' || m.team === 'red';
    let kind = 'propose', label = '';
    if (!isRed) {
      if (/r1$/.test(m.phase) || m.phase === 'propose_r1') { round = 1; label = '第一轮方案'; }
      else if (/propose_real_readonly/.test(m.phase)) { label = '只读处置建议'; }
      else { round = Math.max(round + 1, 2); label = `第 ${round} 轮修正`; }
    } else {
      const r = m.phase.match(/r(\d+)/); const rn = r ? r[1] : String(Math.max(round, 1));
      if (m.verdict === 'revise') { kind = 'reject'; label = '审查驳回'; }
      else if (m.verdict === 'pass') { kind = 'pass'; label = '审查通过'; }
      else if (m.verdict === 'readonly_pass') { kind = 'pass'; label = '只读放行'; }
      else if (m.verdict === 'blocked_rbac' || m.verdict === 'blocked_readonly_env') { kind = 'block'; label = '审查拦截'; }
      else { kind = 'reject'; label = m.verdict_label || '审查意见'; }
      label = `${label}`;
      if (r) label += ` · 第 ${rn} 轮`;
    }
    return `<div class="review ${kind}">
      <div class="review-head"><span class="review-kind">${esc(label)}</span><span class="review-role">${isRed ? '安全红队' : '止血方案专家（蓝方）'}</span></div>
      <div class="review-text">${esc(m.content)}</div>
    </div>`;
  }).join('');
  const raw = {
    proposed_action: inc.proposed_action, proposed_args: inc.proposed_args,
    review_messages: ((inc.evidence || {}).war_room || {}).messages || [],
  };
  const banner = inc.environment === 'real'
    ? '<div class="notice plain" style="margin-bottom:12px">真实监测环境：蓝方只输出只读处置建议，红队仅做合规审查，不进入任何变更执行流程。</div>'
    : '<div class="notice plain" style="margin-bottom:12px">红蓝对抗：蓝方基于共享证据提出止血方案，红队独立审查级联误杀、权限红线与应急规范；被驳回时打回蓝方修正，最多修正一轮。</div>';
  return `<div class="detail-panel">${banner}${rows}
    <div style="margin-top:14px"><details class="raw"><summary>查看原始方案参数、工具名与技术数据</summary><pre>${esc(prettyJson(raw))}</pre></details></div></div>`;
}

/* ---------- 执行记录 ---------- */
function fmtMetric(v, unit) { return v === null || v === undefined ? '—' : `${v}${unit || ''}`; }

function tabExecution(inc) {
  if (inc.environment === 'real') {
    const ev = inc.evidence || {};
    const planner = ((ev.planner || {}).source) || 'rule-real-readonly';
    return `<div class="detail-panel">
      <div class="block"><div class="notice plain">真实监测环境只执行只读诊断，不提供回滚、限流、重启等执行能力；不会创建变更审批单。</div></div>
      <div class="block"><div class="block-title">只读诊断记录</div><div class="mini-facts">
        <div class="mf"><span class="k">诊断方式</span><span class="v">${esc(planner === 'rule-real-readonly' ? '真实探测证据 + 只读规则推理' : planner)}</span></div>
        <div class="mf"><span class="k">触发时间</span><span class="v">${esc(fmtDateTime(inc.created_at))}</span></div>
        <div class="mf"><span class="k">诊断结论</span><span class="v">${esc(inc.diagnosis_label || inc.diagnosis || '—')}</span></div>
        <div class="mf"><span class="k">处置建议</span><span class="v">${((ev.suggestions || []).length)} 条，已展示在事件概览与右侧人工处置区</span></div>
        <div class="mf"><span class="k">人工确认</span><span class="v">${inc.ack_at ? `${esc(inc.owner || '值班人员')} 于 ${esc(fmtDateTime(inc.ack_at))} 确认` : '尚未确认'}</span></div>
      </div></div>
      <div class="block"><details class="raw"><summary>查看只读诊断原始记录</summary><pre>${esc(prettyJson({ result: inc.result, timeline: inc.timeline, planner: ev.planner || {} }))}</pre></details></div>
    </div>`;
  }
  const apr = inc.approval;
  if (!apr) {
    return `<div class="detail-panel"><div class="block"><div class="notice plain">本次事件未发起变更审批，仅输出只读诊断结论。</div></div>
      <div class="block"><div class="block-title">诊断结论</div><div class="diag-text">${esc(inc.diagnosis_label || inc.diagnosis || '—')}</div></div></div>`;
  }
  const receipt = inc.result || {};
  const ok = receipt.ok === true;
  const pre = receipt.pre_verification || {};
  const post = receipt.post_verification || {};
  const exec = receipt.execution || {};
  let compare = '';
  if (Object.keys(pre).length && Object.keys(post).length) {
    const rows = [
      ['服务状态', rawServiceStatus(pre.status), rawServiceStatus(post.status)],
      ['错误率', fmtMetric(pre.error_rate_pct, '%'), fmtMetric(post.error_rate_pct, '%')],
      ['P99 延迟', fmtMetric(pre.p99_ms, ' ms'), fmtMetric(post.p99_ms, ' ms')],
      ['QPS', fmtMetric(pre.qps), fmtMetric(post.qps)],
      ['CPU', fmtMetric(pre.cpu_pct, '%'), fmtMetric(post.cpu_pct, '%')],
      ['数据库连接池', fmtMetric(pre.db_conn_pct, '%'), fmtMetric(post.db_conn_pct, '%')],
      ['运行版本', val(pre.current_version), val(post.current_version)],
      ['限流阈值', fmtMetric(pre.rate_limit_qps, ' QPS'), fmtMetric(post.rate_limit_qps, ' QPS')],
    ];
    compare = `<div class="block"><div class="block-title">执行前后指标对比（由受控执行专家自动复检）</div><div class="table-wrap"><table class="compare-table"><thead><tr><th>指标</th><th>执行前</th><th>执行后（复检）</th></tr></thead><tbody>${rows.map((r, i) => `<tr><td>${r[0]}</td><td class="bad">${esc(r[1])}</td><td class="${i === 0 ? 'good' : ''}">${esc(r[2])}</td></tr>`).join('')}</tbody></table></div></div>`;
  }
  let resultNotice = '';
  if (apr.category === 'pending') resultNotice = '<div class="notice warn">尚未执行：等待值班人员人工审批。批准后会在执行前再次校验权限、参数、ETag 版本与幂等键。</div>';
  else if (ok) resultNotice = `<div class="notice ok">执行成功：复检确认服务状态为「${esc(rawServiceStatus(post.status))}」，错误率 ${esc(fmtMetric(post.error_rate_pct, '%'))}、P99 ${esc(fmtMetric(post.p99_ms, ' ms'))}。</div>`;
  else {
    const msgMap = { rejected: '审批已被拒绝，未执行任何变更；事件不会因此视为已恢复。', version_conflict: '配置版本冲突：审批绑定的版本与当前线上版本不一致，已硬拦截。', invalid_args: '参数校验未通过，未执行变更。', rbac_denied: '权限拦截：当前角色无权批准或执行该变更。', approval_expired: '审批单已超过有效期，自动作废。', sandbox_reset: '演练环境已重置，旧审批单已失效。' };
    let msg = msgMap[receipt.code || apr.receipt_code] || apr.receipt_message_label || apr.decision_note_label || '未执行变更';
    if (receipt.code === 'version_conflict') msg += `（审批绑定 v${apr.expected_version}，当前 v${receipt.live_version != null ? receipt.live_version : '未知'}）`;
    if (receipt.code === 'invalid_args' && receipt.message) msg += ` ${humanize(receipt.message)}`;
    resultNotice = `<div class="notice warn">${esc(msg)}</div>`;
  }
  const execSummary = ok ? `${toolName(apr.tool_name)} · ${apr.service_label} ${apr.change_summary}${exec.action ? '' : ''}` : '—';
  return `<div class="detail-panel">
    <div class="block">
      <div class="block-title">审批记录</div>
      <div class="kv-list">
        <div class="kv-row"><span class="k">审批单号</span><span class="v mono">${esc(apr.id)}</span></div>
        <div class="kv-row"><span class="k">审批状态</span><span class="v">${statusHtml(apr.status, apr.status_label)}</span></div>
        <div class="kv-row"><span class="k">审批人</span><span class="v">${esc(val(apr.decided_by, '尚未决策'))}</span></div>
        <div class="kv-row"><span class="k">决策时间</span><span class="v mono">${esc(apr.category === 'pending' ? '—' : fmtDateTime(apr.updated_at))}</span></div>
        <div class="kv-row"><span class="k">拟执行工具</span><span class="v">${esc(apr.tool_label)}</span></div>
        <div class="kv-row"><span class="k">目标服务</span><span class="v">${esc(apr.service_label)}</span></div>
        <div class="kv-row"><span class="k">变更差异</span><span class="v">${esc(apr.change_summary)}</span></div>
        <div class="kv-row"><span class="k">审批备注</span><span class="v">${esc(val(apr.decision_note_label, '—'))}</span></div>
      </div>
    </div>
    <div class="block">${resultNotice}</div>
    <div class="block">
      <div class="block-title">版本校验与幂等回执</div>
      <div class="kv-list">
        <div class="kv-row"><span class="k">配置版本锁</span><span class="v mono">v${esc(apr.expected_version)}</span></div>
        <div class="kv-row"><span class="k">实际执行</span><span class="v">${esc(execSummary)}</span></div>
        <div class="kv-row"><span class="k">幂等键</span><span class="v mono" style="word-break:break-all">${esc(val(ok ? receipt.idempotency_key : '', '—'))}</span></div>
        <div class="kv-row"><span class="k">回执类型</span><span class="v">${ok ? (receipt.idempotent_replay ? '重复提交重放首次回执' : '首次执行回执') : '—'}</span></div>
      </div>
    </div>
    ${compare}
    <div class="block"><div class="block-title">原始记录</div>
      <details class="raw"><summary>查看原始执行轨迹与回执</summary><pre>${esc(prettyJson({ approval: { id: apr.id, status: apr.status, tool_name: apr.tool_name, tool_args: apr.tool_args, expected_version: apr.expected_version, receipt: apr.receipt }, incident_result: inc.result }))}</pre></details>
    </div>
  </div>`;
}

/* =====================================================================
   右侧处置面板与审批操作
   ===================================================================== */
function argsText(apr) {
  const a = apr.tool_args || {};
  const svc = apr.service_label || svcName(a.service || apr.service);
  if (apr.tool_name === 'rollback_release') return `目标服务：${svc}；目标版本：${a.target_version || '—'}`;
  if (apr.tool_name === 'set_rate_limit') return `目标服务：${svc}；最大 QPS：${a.max_qps != null ? a.max_qps : '—'}`;
  if (apr.tool_name === 'restart_service') return `目标服务：${svc}；无需额外参数`;
  return `目标服务：${svc}`;
}

function actionTitle(apr) {
  const svc = apr.service_label || '目标服务';
  if (apr.tool_name === 'rollback_release') return `回滚${svc}`;
  if (apr.tool_name === 'set_rate_limit') return `调整${svc}限流`;
  if (apr.tool_name === 'restart_service') return `重启${svc}`;
  return `${apr.tool_label || '变更'} · ${svc}`;
}

function paramEditorHtml(apr) {
  const args = apr.tool_args || {};
  const s = apr.service_label || '';
  if (apr.tool_name === 'rollback_release') {
    return `<div class="param-edit"><div class="helper">变更对象：${esc(s)}（审批单已锁定，不可更换服务）</div><div class="field"><label for="arg-target-${esc(apr.id)}">目标版本</label><input type="text" id="arg-target-${esc(apr.id)}" data-arg="target_version" value="${esc(args.target_version || '')}" placeholder="例如 v1.9.2"/><div class="hint">目标版本必须在可回滚版本清单内，且不能等于当前运行版本；非法参数会被参数闸门拒绝，审批单保持待审批。</div></div></div>`;
  }
  if (apr.tool_name === 'set_rate_limit') {
    return `<div class="param-edit"><div class="helper">变更对象：${esc(s)}（审批单已锁定，不可更换服务）</div><div class="field"><label for="arg-qps-${esc(apr.id)}">最大 QPS 阈值</label><input type="number" id="arg-qps-${esc(apr.id)}" data-arg="max_qps" min="100" max="10000" value="${esc(args.max_qps != null ? args.max_qps : '')}"/><div class="hint">限流阈值必须在 100 ~ 10000 QPS 之间；超出范围会被参数闸门拒绝，审批单保持待审批。</div></div></div>`;
  }
  return `<div class="param-edit"><div class="helper">滚动重启无需额外参数；审批单锁定的目标服务「${esc(s)}」不可更改。</div></div>`;
}

function approvalSideHtml(apr, inc, opts) {
  const pending = apr.status === 'pending' || apr.status === 'deciding';
  const isIntern = state.role === 'intern';
  const uid = opts && opts.uid ? opts.uid : apr.id;
  let html = `<aside class="side-card approval-panel" data-apr-id="${esc(apr.id)}" data-uid="${esc(uid)}">`;
  if (pending) {
    const remain = remainSeconds(apr.expires_at);
    const expired = remain !== null && remain <= 0;
    html += `<div class="side-kicker">${statusHtml(apr.status, apr.status_label)}</div>
      <div class="side-title">${esc(actionTitle(apr))}</div>
      <div class="side-diff">${esc(apr.change_summary)}</div>
      <div class="side-kv">
        <div class="row"><span class="k">配置版本锁</span><span class="v mono">#${esc(apr.expected_version)}</span></div>
        <div class="row"><span class="k">剩余时间</span><span class="v"><span class="countdown ${expired ? 'expired' : (remain !== null && remain <= 300 ? 'urgent' : '')}" data-expires="${esc(apr.expires_at)}">${esc(fmtRemain(remain))}</span></span></div>
      </div>
      <details class="side-more"><summary>查看与修改参数</summary>${paramEditorHtml(apr)}</details>
      <input type="text" class="side-note" id="apr-note-${esc(uid)}" maxlength="200" placeholder="审批备注（可选，写入审计）"/>
      <div class="side-actions"><button class="btn primary" data-decide="approve" ${isIntern || expired ? 'disabled' : ''}>批准并执行</button><button class="btn danger" data-decide="reject" ${isIntern || expired ? 'disabled' : ''}>拒绝</button></div>
      ${isIntern ? '<div class="helper">当前身份为实习研发（只读），无权审批变更。</div>' : ''}
      ${expired ? '<div class="helper">审批单已过期，请刷新页面查看最终状态。</div>' : ''}`;
  } else {
    const titles = { executed: '变更已执行', rejected: '变更已被拒绝', version_conflict: '配置版本已变化', expired: '审批已超时作废', failed: '审批单已失效' };
    let msg = '';
    if (apr.category === 'executed') msg = `已由${apr.decided_by || '值班人员'}批准并执行，指标复检通过，详见「执行记录」。`;
    else if (apr.category === 'rejected') msg = (apr.decision_note_label || '人工拒绝执行高危变更') + '。服务故障仍需人工处置。';
    else if (apr.category === 'version_conflict') msg = (apr.decision_note_label || apr.receipt_message_label || '配置版本已发生变化，审批被拦截。') + ' 未执行任何变更。';
    else if (apr.category === 'expired') msg = apr.decision_note_label || '审批单已超过有效期自动作废，未执行任何变更。';
    else msg = (apr.decision_note_label || apr.receipt_message_label || '该审批单已失效，未执行任何变更。');
    let verifyMini = '';
    if (apr.category === 'executed' && inc && inc.result && inc.result.pre_verification && inc.result.post_verification) {
      const pre = inc.result.pre_verification;
      const post = inc.result.post_verification;
      const vRows = [];
      if (pre.error_rate_pct != null && post.error_rate_pct != null) vRows.push(`<div class="row"><span class="k">错误率</span><span class="v mono">${esc(pre.error_rate_pct)}% → ${esc(post.error_rate_pct)}%</span></div>`);
      if (pre.p99_ms != null && post.p99_ms != null) vRows.push(`<div class="row"><span class="k">P99 延迟</span><span class="v mono">${esc(pre.p99_ms)} → ${esc(post.p99_ms)} ms</span></div>`);
      if (pre.status && post.status) vRows.push(`<div class="row"><span class="k">复检状态</span><span class="v">${esc(rawServiceStatus(pre.status))} → ${esc(rawServiceStatus(post.status))}</span></div>`);
      if (vRows.length) verifyMini = `<div class="side-kv">${vRows.join('')}</div>`;
    }
    html += `<div class="side-kicker">${statusHtml(apr.status, apr.status_label)}</div>
      <div class="side-title">${esc(titles[apr.category] || apr.status_label)}</div>
      <div class="side-diff">${esc(actionTitle(apr))} · ${esc(apr.change_summary)}</div>
      ${verifyMini}
      <div class="side-msg">${esc(msg)}</div>`;
  }
  html += `<details class="side-more"><summary>更多操作</summary><div class="param-edit">
      <button class="btn sm" data-side-drift ${!pending || isIntern ? 'disabled' : ''}>模拟外部配置漂移（审批期间版本 +1）</button>
      <button class="btn sm" data-side-replay ${apr.status !== 'executed' ? 'disabled' : ''}>测试重复提交（幂等回执）</button>
      <div class="helper">演练辅助：验证配置版本漂移拦截与重复提交幂等，不会影响真实监测环境。</div>
    </div></details>
  </aside>`;
  return html;
}

function realSideHtml(inc) {
  if (inc.lifecycle === 'closed') return '<aside class="side-card quiet">事件已归档，无需进一步处置。</aside>';
  const isIntern = state.role === 'intern';
  const acked = !!inc.ack_at;
  const canAck = ['awaiting_human', 'observing'].includes(inc.lifecycle) && !acked && !isIntern;
  const canClose = !isIntern;
  let title = '人工处置';
  let msg = '服务尚未恢复。值守仅提供只读诊断建议，请人工排查处理。';
  if (inc.lifecycle === 'observing') msg = '检测已首次成功，正在等待连续恢复确认，请继续观察。';
  if (inc.lifecycle === 'recovered') msg = '服务检测已恢复并完成确认，可确认后归档。';
  if (inc.lifecycle === 'failed') msg = '只读诊断未能完成，请人工查看服务检测记录并排查。';
  return `<aside class="side-card real-side">
    <div class="side-kicker">${statusHtml(inc.lifecycle, inc.lifecycle_label)}</div>
    <div class="side-title">${title}</div>
    <div class="side-msg">${esc(msg)}</div>
    ${inc.owner ? `<div class="helper">负责人：${esc(inc.owner)}${inc.ack_at ? ' · 已确认 ' + esc(fmtTime(inc.ack_at)) : ''}</div>` : ''}
    <div class="side-real-actions">
      <button class="btn span2" id="real-recheck">重新检测</button>
      <button class="btn" id="real-ack" ${canAck ? '' : 'disabled'}>${acked ? '已确认事件' : '确认事件'}</button>
      <button class="btn" id="real-close" ${canClose ? '' : 'disabled'}>${inc.lifecycle === 'recovered' ? '确认并归档' : '归档事件'}</button>
    </div>
    ${isIntern ? '<div class="helper">当前身份为实习研发（只读），不可确认或归档事件。</div>' : ''}
    <div class="field side-real-note"><label class="field-label" for="real-note">处理备注（添加说明时必填）</label><textarea id="real-note" maxlength="1000" placeholder="记录排查过程或处置结果"></textarea></div>
    <button class="btn sm" id="real-note-btn" ${isIntern ? 'disabled' : ''}>添加说明</button>
    <div class="helper">真实监测环境不提供回滚、重启、限流等执行入口。</div>
  </aside>`;
}

function collectEditedArgs(panel, apr) {
  const inputs = Array.from(panel.querySelectorAll('[data-arg]'));
  if (!inputs.length) return null;
  const args = Object.assign({}, apr.tool_args || {});
  inputs.forEach(el => {
    const key = el.dataset.arg;
    let v = el.value.trim();
    if (key === 'max_qps') { const n = Number(v); v = v !== '' && !isNaN(n) ? n : v; }
    args[key] = v;
  });
  if (JSON.stringify(args) === JSON.stringify(Object.assign({}, apr.tool_args || {}))) return null;
  return args;
}

function describeDecision(out, apr) {
  const r = out.result || {};
  if (r.ok) {
    if (r.idempotent_replay) return { kind: 'ok', msg: '命中幂等键：返回首次执行回执，没有发生第二次变更' };
    const pv = r.post_verification || {};
    return { kind: 'ok', msg: `批准并执行成功：${toolName(apr.tool_name)} · ${apr.service_label}，复检状态「${rawServiceStatus(pv.status)}」` };
  }
  const map = {
    rejected: '已拒绝该变更', version_conflict: '配置版本已变化，审批被硬拦截，未执行变更',
    rbac_denied: '当前身份无权审批或执行该变更', approval_expired: '审批单已超时作废，未执行变更',
    sandbox_reset: '演练环境已重置，旧审批单已失效', readonly_environment: '真实监测环境禁止执行变更',
    approval_in_progress: '审批单正在被处理，请稍后刷新', resume_failed: '恢复执行异常，审批单已退回待处理',
  };
  if (r.code === 'invalid_args') return { kind: 'err', msg: '参数校验未通过：' + humanize(r.message || '非法参数') };
  return { kind: 'err', msg: map[r.code] || humanize(r.message || '') || '决策未执行' };
}

async function bindApprovalPanels(root, inc, opts = {}) {
  const panels = $$('.approval-panel', root);
  panels.forEach(panel => {
    const aprId = panel.dataset.aprId;
    const apr = (inc && inc.approval && inc.approval.id === aprId) ? inc.approval : null;
    const decide = async (decision) => {
      const btns = $$('button', panel);
      const noteEl = panel.querySelector('input.side-note,textarea.side-note');
      const note = noteEl ? noteEl.value.trim() : '';
      let edited = null;
      if (decision === 'approve' && apr) { try { edited = collectEditedArgs(panel, apr); } catch (e) { toast(e.message, 'err'); return; } }
      btns.forEach(b => { if (b.matches('[data-decide]')) b.disabled = true; });
      try {
        const out = await api(`/approvals/${encodeURIComponent(aprId)}/decide`, { method: 'POST', body: { decision, actor_role: state.role, actor_name: ROLE_NAMES[state.role] || state.role, note, edited_args: edited || null } });
        const verdict = describeDecision(out, apr || (inc && inc.approval) || { tool_name: '', service_label: '' });
        toast(verdict.msg, verdict.kind === 'ok' ? 'ok' : 'err');
        await renderRoute();
      } catch (e) { toast(e.message, 'err'); btns.forEach(b => { if (b.matches('[data-decide]')) b.disabled = false; }); }
    };
    const approveBtn = panel.querySelector('[data-decide="approve"]'); if (approveBtn) approveBtn.addEventListener('click', () => decide('approve'));
    const rejectBtn = panel.querySelector('[data-decide="reject"]'); if (rejectBtn) rejectBtn.addEventListener('click', () => decide('reject'));
    const driftBtn = panel.querySelector('[data-side-drift]');
    if (driftBtn) driftBtn.addEventListener('click', async () => {
      if (!apr) return;
      try {
        await api('/sandbox/bump-version', { method: 'POST', body: { service: apr.service, reason: '模拟审批等待期间另一值班人员修改线上配置' } });
        toast('已模拟外部修改配置：目标服务配置版本 +1。现在点击「批准并执行」将触发版本冲突拦截。');
        await renderRoute();
      } catch (e) { toast(e.message, 'err'); }
    });
    const replayBtn = panel.querySelector('[data-side-replay]');
    if (replayBtn) replayBtn.addEventListener('click', async () => {
      try {
        const out = await api(`/approvals/${encodeURIComponent(aprId)}/decide`, { method: 'POST', body: { decision: 'approve', actor_role: state.role, actor_name: ROLE_NAMES[state.role] || state.role, note: '重复提交幂等校验' } });
        const verdict = describeDecision(out, apr || (inc && inc.approval) || { tool_name: '', service_label: '' });
        toast(verdict.msg, verdict.kind === 'ok' ? 'ok' : 'err');
        await renderRoute();
      } catch (e) { toast(e.message, 'err'); }
    });
  });
}

function bindRealActions(root, inc) {
  const recheck = $('#real-recheck', root);
  if (recheck) recheck.addEventListener('click', async () => {
    recheck.disabled = true; recheck.textContent = '检测中…';
    try {
      const r = await api(`/api/monitor/services/${encodeURIComponent(inc.service_id)}/check-now`, { method: 'POST' });
      const c = r.check;
      toast(c.ok ? `重新检测成功：HTTP ${c.http_status} · ${c.latency_ms} ms` : `重新检测失败：${c.failure_label || failureName(c.failure_kind)}`, c.ok ? 'ok' : 'err');
      await renderRoute();
    } catch (e) { toast(e.message, 'err'); recheck.disabled = false; recheck.textContent = '重新检测'; }
  });
  const ack = $('#real-ack', root);
  if (ack) ack.addEventListener('click', async () => {
    const note = ($('#real-note', root) || {}).value || '';
    try { await api(`/api/incidents/${encodeURIComponent(inc.id)}/ack`, { method: 'POST', body: Object.assign({ note }, actorPayload()) }); toast('已确认事件，负责人已记录'); await renderRoute(); } catch (e) { toast(e.message, 'err'); }
  });
  const noteBtn = $('#real-note-btn', root);
  if (noteBtn) noteBtn.addEventListener('click', async () => {
    const ta = $('#real-note', root); const note = ta ? ta.value.trim() : '';
    if (!note) { toast('请先填写处理备注', 'err'); if (ta) ta.focus(); return; }
    try { await api(`/api/incidents/${encodeURIComponent(inc.id)}/note`, { method: 'POST', body: Object.assign({ note }, actorPayload()) }); toast('已添加补充说明'); await renderRoute(); } catch (e) { toast(e.message, 'err'); }
  });
  const closeBtn = $('#real-close', root);
  if (closeBtn) closeBtn.addEventListener('click', async () => {
    const note = ($('#real-note', root) || {}).value || '';
    try { await api(`/api/incidents/${encodeURIComponent(inc.id)}/close`, { method: 'POST', body: Object.assign({ note }, actorPayload()) }); toast('事件已归档'); await renderRoute(); } catch (e) { toast(e.message, 'err'); }
  });
}

/* =====================================================================
   事件详情页
   ===================================================================== */
async function viewIncidentDetail(root, id, params, seq) {
  const data = await api(`/api/incidents/${encodeURIComponent(id)}`);
  if (seq !== state.renderSeq) return;
  const inc = data.incident;
  const tabs = [['overview', '事件概览'], ['evidence', '排查证据'], ['safety', '安全审查'], ['execution', '执行记录']];
  let tab = params.get('tab') || 'overview';
  if (!tabs.some(t => t[0] === tab)) tab = 'overview';
  const content = tab === 'overview' ? tabOverview(inc) : (tab === 'evidence' ? tabEvidence(inc) : (tab === 'safety' ? tabSafety(inc) : tabExecution(inc)));
  let side;
  if (inc.environment === 'real') side = realSideHtml(inc);
  else if (inc.approval) side = approvalSideHtml(inc.approval, inc, { uid: 'side' });
  else side = '<aside class="side-card quiet">本次事件仅输出只读诊断结论，未创建审批单，无需人工审批。侧栏不展示与当前故障无关的信息。</aside>';
  const meta = [
    ['发生时间', fmtDateTime(inc.created_at)],
    ['持续时间', incidentDuration(inc)],
    ['影响服务', inc.root_service || '—'],
    ['来源环境', inc.environment_label || envLabel(inc.environment)],
    ['严重等级', inc.severity_label || '未分级'],
  ];
  if (inc.owner) meta.push(['负责人', inc.owner]);
  const banner = inc.environment === 'sandbox'
    ? `<div class="env-banner sandbox"><span class="mark"></span>模拟演练 · 本事件来自隔离的故障演练环境，以下指标、日志与变更均为模拟数据，不计入真实监测统计。</div>`
    : `<div class="env-banner real"><span class="mark"></span>真实监测 · 以下结论仅基于实际采集到的 HTTP 健康检查数据；证据不足时不会推断具体根因，也不提供线上变更执行。</div>`;
  root.innerHTML = `
    <div class="detail-head">
      <div class="crumb"><a href="#/incidents">故障事件</a> / <span class="mono">${esc(String(inc.id).toUpperCase())}</span></div>
      <div class="detail-title-row"><h1>${esc(inc.title)}</h1>${statusHtml(inc.lifecycle, inc.lifecycle_label)}</div>
      <div class="meta-row">${meta.map(m => `<div class="meta-item"><span class="k">${esc(m[0])}</span><span class="v">${esc(m[1])}</span></div>`).join('')}</div>
      ${banner}
    </div>
    <div class="detail-layout">
      <div class="detail-main">
        <div class="tabs" role="tablist">${tabs.map(t => `<button class="tab-btn ${t[0] === tab ? 'active' : ''}" data-tab="${t[0]}" role="tab">${t[1]}</button>`).join('')}</div>
        <div class="tab-surface">${content}</div>
      </div>
      <aside class="detail-side">${side}</aside>
    </div>`;
  $$('[data-tab]', root).forEach(btn => btn.addEventListener('click', () => {
    const obj = paramsToObj(params); obj.tab = btn.dataset.tab; if (obj.tab === 'overview') delete obj.tab;
    navigate(buildHash(`incidents/${inc.id}`, obj));
  }));
  if (inc.environment === 'real') bindRealActions(root, inc);
  else await bindApprovalPanels(root, inc, { origin: 'detail' });
  tickCountdowns();
}

/* =====================================================================
   变更审批中心
   ===================================================================== */
async function viewApprovals(root, params, seq) {
  const category = params.get('category') || 'pending';
  const openId = params.get('open') || '';
  const data = await api('/api/approvals?category=' + encodeURIComponent(category));
  if (seq !== state.renderSeq) return;
  const counts = data.counts || {};
  const order = ['pending', 'executed', 'rejected', 'expired', 'version_conflict', 'failed'];
  const tabs = order.map(k => `<button class="tab-btn ${k === category ? 'active' : ''}" data-cat="${k}">${APPROVAL_CATEGORY_LABELS[k]}<span class="count">${counts[k] || 0}</span></button>`).join('');
  const items = data.items || [];
  let table;
  if (!items.length) {
    const tip = category === 'pending' ? '当前没有待审批的变更。可以在「故障演练」中运行高危变更剧本，审批单会挂起在这里等待人工处理。' : '该分类下暂无审批单。';
    table = `<div class="empty-inline">${tip}${category === 'pending' ? '<div style="margin-top:10px"><a class="btn sm" href="#/drill">去故障演练</a></div>' : ''}</div>`;
  } else {
    const rows = items.map(a => {
      const pending = a.category === 'pending';
      const remain = pending ? `<span class="countdown ${(remainSeconds(a.expires_at) !== null && remainSeconds(a.expires_at) <= 300) ? 'urgent' : ''}" data-expires="${esc(a.expires_at)}">${esc(fmtRemain(remainSeconds(a.expires_at)))}</span>` : '<span class="faint">—</span>';
      const p = Object.assign({ category, open: a.id }, {});
      return `<tr class="clickable" data-href="${esc(buildHash('approvals', p))}">
        <td><div class="cell-strong">${esc(a.incident_title || a.incident_id)}</div><div class="cell-sub mono">${esc(a.incident_id)}</div></td>
        <td>${esc(a.service_label)}</td><td>${esc(a.tool_label)}</td><td>${esc(a.change_summary)}</td>
        <td class="mono nowrap">${esc(fmtShort(a.created_at))}</td><td>${remain}</td><td>${statusHtml(a.status, a.status_label)}</td></tr>`;
    }).join('');
    table = `<div class="panel"><div class="table-wrap"><table class="data"><thead><tr><th>关联事件</th><th>目标服务</th><th>变更类型</th><th>变更差异</th><th>申请时间</th><th>剩余审批时间</th><th>审批状态</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
  }
  root.innerHTML = `
    <div class="page-head"><div><h1 class="page-title">变更审批</h1><p class="page-sub">所有高危写操作都必须经过人工审批。审批通过后仍会校验权限、参数边界、配置版本锁与幂等键；审批状态与故障事件状态分开管理。</p></div></div>
    <div class="tabs">${tabs}</div>
    <div style="margin-top:12px">${table}</div>`;
  bindRowLinks(root);
  $$('[data-cat]', root).forEach(btn => btn.addEventListener('click', () => navigate(buildHash('approvals', { category: btn.dataset.cat }))));
  tickCountdowns();

  if (openId) {
    let detail;
    try { detail = await api(`/api/approvals/${encodeURIComponent(openId)}`); } catch (e) { toast(e.message, 'err'); return; }
    if (state.renderSeq !== seq) return;
    const apr = detail.approval;
    const pending = apr.category === 'pending';
    const noteLabel = apr.decision_note_label || '';
    const drawerHtml = `
      <div class="drawer-head"><div><h2>审批详情</h2><div class="drawer-sub mono">${esc(apr.id)}</div></div><button class="icon-btn" data-drawer-close aria-label="关闭">×</button></div>
      <div class="drawer-body approval-panel" data-apr-id="${esc(apr.id)}" data-uid="drawer">
        <div class="inline-actions">${statusHtml(apr.status, apr.status_label)}<span class="helper">${esc(apr.incident_title || '')}</span></div>
        <div class="status-board">
          <div class="sb-row"><span class="k">变更对象</span><span class="v">${esc(apr.service_label)} · ${esc(apr.tool_label)}</span></div>
          <div class="sb-row"><span class="k">变更前后差异</span><span class="v mono">${esc(apr.change_summary)}</span></div>
          <div class="sb-row"><span class="k">影响说明</span><span class="v">${esc(apr.impact_text || '—')}</span></div>
          <div class="sb-row"><span class="k">风险说明</span><span class="v">${esc(apr.risk_text || '—')}</span></div>
          <div class="sb-row"><span class="k">配置版本锁</span><span class="v mono">#${esc(apr.expected_version)}</span></div>
          <div class="sb-row"><span class="k">审批剩余时间</span><span class="v">${pending ? `<span class="countdown" data-expires="${esc(apr.expires_at)}">${esc(fmtRemain(remainSeconds(apr.expires_at)))}</span>` : '—'}</span></div>
          <div class="sb-row"><span class="k">实际参数</span><span class="v">${esc(argsText(apr))}</span></div>
          <div class="sb-row"><span class="k">关联事件</span><span class="v"><a href="#/incidents/${esc(apr.incident_id)}">查看事件详情 →</a></span></div>
          ${noteLabel && !pending ? `<div class="sb-row"><span class="k">审批结论</span><span class="v">${esc(noteLabel)}</span></div>` : ''}
        </div>
        ${pending ? `<input type="text" class="side-note" maxlength="200" placeholder="审批备注（可选，写入不可变审计）"/>
          <div class="side-actions"><button class="btn primary" data-decide="approve" ${state.role === 'intern' ? 'disabled' : ''}>批准并执行</button><button class="btn danger" data-decide="reject" ${state.role === 'intern' ? 'disabled' : ''}>拒绝</button></div>
          ${state.role === 'intern' ? '<div class="helper">当前身份为实习研发（只读），无权审批变更。</div>' : '<div class="helper">如需修改参数，请进入关联事件详情页的右侧处置面板操作；批准时会重新校验角色权限、参数边界、配置版本锁与幂等键。</div>'}` : ''}
        <details class="raw"><summary>查看原始审批字段</summary><pre>${esc(prettyJson({ id: apr.id, tool_name: apr.tool_name, tool_args: apr.tool_args, expected_version: apr.expected_version, idempotency_key: apr.idempotency_key, status: apr.status, receipt: apr.receipt }))}</pre></details>
      </div>`;
    openDrawer(drawerHtml, { label: '审批详情', narrow: true, onClose: () => navigate(buildHash('approvals', { category })) });
    await bindApprovalPanels($('#drawer-root'), detail.incident ? { approval: apr, environment: 'sandbox' } : null, { origin: 'drawer' });
    tickCountdowns();
  }
}
