/* 值守 OpsCopilot v2.0 · 故障演练、操作审计、系统设置 */
'use strict';

/* =====================================================================
   故障演练（隔离测试中心）
   ===================================================================== */
async function viewDrill(root, params, seq) {
  const data = await api('/api/drill/scenarios');
  if (seq !== state.renderSeq) return;
  const rows = (data.items || []).map(sc => `<tr>
    <td><div class="cell-strong">${esc(sc.display_name)}</div><div class="cell-sub">${esc(sc.title)}</div></td>
    <td>${esc(sc.verifies)}</td>
    <td>${esc(sc.expected_action_label)}</td>
    <td><button class="btn sm" data-run="${esc(sc.id)}">开始演练</button></td></tr>`).join('');
  root.innerHTML = `
    <div class="page-head">
      <div><h1 class="page-title">故障演练</h1><p class="page-sub">隔离的故障演练中心，用于验证多 Agent 排查、红蓝审查与受控变更能力。演练事件与模拟指标只存在于演练环境，不会计入真实监测统计。</p></div>
      <div class="page-actions"><button class="btn" id="drill-reset">重置演练集群</button></div>
    </div>
    <div class="panel"><div class="table-wrap"><table class="data">
      <thead><tr><th style="width:46%">剧本名称</th><th>验证能力</th><th>预期操作</th><th style="width:120px">操作</th></tr></thead>
      <tbody>${rows}</tbody></table></div></div>
    <div class="helper" style="margin-top:10px">演练环境包含 4 个模拟服务（网关、订单、支付、检索）${data.pending_approvals ? `，当前有 ${data.pending_approvals} 张待审批单` : ''}。点击「开始演练」会重置靶场并注入对应故障，随后跳转到统一的事件详情页；重置演练集群会让未决策的旧审批单立即失效。</div>`;
  $$('[data-run]', root).forEach(btn => btn.addEventListener('click', async () => {
    const original = btn.textContent; btn.disabled = true; btn.textContent = '注入中…';
    try {
      const res = await api('/api/drill/run', { method: 'POST', body: { scenario_id: btn.dataset.run, actor_role: state.role, actor_name: ROLE_NAMES[state.role] || state.role } });
      const pending = res.pending_approval ? '，高危变更已挂起等待人工审批' : '，本次为只读排查';
      toast(`演练已启动：${res.incident.title}${pending}`);
      navigate(`#/incidents/${res.incident.id}`);
    } catch (e) { toast(e.message, 'err'); btn.disabled = false; btn.textContent = original; }
  }));
  const reset = $('#drill-reset', root);
  if (reset) reset.addEventListener('click', async () => {
    reset.disabled = true;
    try {
      await api('/sandbox/reset', { method: 'POST' });
      toast('演练集群已重置为健康基线，旧审批单已失效');
      await renderRoute();
    } catch (e) { toast(e.message, 'err'); reset.disabled = false; }
  });
}

/* =====================================================================
   操作审计
   ===================================================================== */
async function viewAudit(root, params, seq) {
  const environment = params.get('environment') || '';
  const category = params.get('category') || '';
  const service = params.get('service') || '';
  const range = params.get('range') || '';
  const qs = new URLSearchParams();
  qs.set('limit', '200');
  if (environment) qs.set('environment', environment);
  if (category) qs.set('category', category);
  if (service) qs.set('service', service);
  if (range) qs.set('since', rangeSince(range));
  const [data, mon] = await Promise.all([api('/api/audit?' + qs.toString()), api('/api/monitor/services')]);
  if (seq !== state.renderSeq) return;
  const items = data.items || [];
  const envOpts = [['', '全部环境'], ['real', '真实监测'], ['sandbox', '故障演练'], ['system', '系统']].map(([v, l]) => `<option value="${v}" ${environment === v ? 'selected' : ''}>${l}</option>`).join('');
  const catOpts = AUDIT_CATEGORY_OPTIONS.map(([v, l]) => `<option value="${v}" ${category === v ? 'selected' : ''}>${l}</option>`).join('');
  const svcOpts = [`<option value="">全部服务</option>`]
    .concat((mon.items || []).map(s => `<option value="${esc(s.id)}" ${service === s.id ? 'selected' : ''}>${esc(s.name)}（真实监测）</option>`))
    .concat(Object.keys(SERVICE_CN).map(k => `<option value="${esc(k)}" ${service === k ? 'selected' : ''}>${esc(SERVICE_CN[k])}（演练）</option>`)).join('');
  const rangeOpts = RANGE_OPTIONS.map(([v, l]) => `<option value="${v}" ${range === v ? 'selected' : ''}>${l}</option>`).join('');
  const hasFilter = environment || category || service || range;
  let list;
  if (!items.length) {
    list = `<div class="empty-inline">${hasFilter ? '没有符合条件的审计记录，可以尝试清空筛选。' : '暂无审计记录。添加监测服务、运行故障演练或修改系统设置后，操作会记录在这里。'}</div>`;
  } else {
    list = items.map(a => `<div class="audit-row">
      <div class="audit-line">
        <span class="audit-time mono" title="${esc(fmtDateTime(a.created_at))}">${esc(fmtShort(a.created_at))}</span>
        <span class="audit-actor">${esc(a.actor_label)}</span>
        <span class="audit-summary">${esc(a.summary)}</span>
        <span class="audit-env">${esc(a.environment_label)}</span>
        <span class="audit-link">${a.incident_id ? `<a href="#/incidents/${esc(a.incident_id)}">事件</a>` : ''}</span>
      </div>
      <details class="raw audit-raw"><summary>原始数据</summary><pre>${esc(prettyJson(a.raw_detail))}</pre></details>
    </div>`).join('');
  }
  root.innerHTML = `
    <div class="page-head"><div><h1 class="page-title">操作审计</h1><p class="page-sub">服务配置、真实检测异常、故障事件、Agent 排查、审批决策、版本冲突、权限拦截与系统设置修改都会留下记录。</p></div><div class="page-meta"><span>共 ${items.length} 条</span></div></div>
    <div class="filters">
      <div class="field"><label for="aud-env">环境</label><select id="aud-env">${envOpts}</select></div>
      <div class="field"><label for="aud-cat">事件类型</label><select id="aud-cat">${catOpts}</select></div>
      <div class="field" style="flex-basis:200px"><label for="aud-svc">服务</label><select id="aud-svc">${svcOpts}</select></div>
      <div class="field"><label for="aud-range">时间</label><select id="aud-range">${rangeOpts}</select></div>
      <div class="spacer"></div>
      ${hasFilter ? '<button class="btn ghost sm" id="aud-clear">清空筛选</button>' : ''}
    </div>
    <div class="audit-list">${list}</div>
    <div class="helper" style="margin-top:12px">说明：审计日志为追加式记录（只追加、不更新），基于 SQLite WAL 持久化；原始明细默认折叠，敏感字段在展示前已脱敏。SQLite WAL 本身不等于密码学防篡改，拥有数据库写权限的人仍可修改底层文件。</div>`;
  const apply = () => {
    const obj = { environment: $('#aud-env').value, category: $('#aud-cat').value, service: $('#aud-svc').value, range: $('#aud-range').value };
    navigate(buildHash('audit', obj));
  };
  ['aud-env', 'aud-cat', 'aud-svc', 'aud-range'].forEach(id => { const el = $('#' + id); if (el) el.addEventListener('change', apply); });
  const clear = $('#aud-clear'); if (clear) clear.addEventListener('click', () => navigate('#/audit'));
}

/* =====================================================================
   系统设置
   ===================================================================== */
const SETTINGS_SECTIONS = [
  ['general', '通用设置'], ['monitoring', '监测策略'], ['sources', '数据源接入'], ['model', '模型配置'],
  ['knowledge', '知识库连接'], ['approval', '审批策略'], ['notifications', '通知渠道'], ['about', '关于值守'],
];

function flashBox(result, okPrefix, errPrefix) {
  if (!result) return '';
  if (result.ok) return `<div class="test-result ok">${esc(okPrefix)}${esc(result.message || '')}</div>`;
  return `<div class="test-result err">${esc(errPrefix)}${esc(result.message || '')}</div>`;
}

async function viewSettings(root, section, params, seq) {
  if (!SETTINGS_SECTIONS.some(s => s[0] === section)) section = 'general';
  state.settingsTab = section;
  const navSetting = $('#nav-settings'); if (navSetting) navSetting.setAttribute('href', `#/settings/${section}`);
  const reqs = [api('/api/settings')];
  reqs.push(section === 'about' ? api('/api/about') : Promise.resolve(null));
  reqs.push(section === 'sources' ? api('/api/monitor/services') : Promise.resolve(null));
  const [data, about, mon] = await Promise.all(reqs);
  if (seq !== state.renderSeq) return;
  state.settings = data;
  const ro = canOperate() ? '' : 'disabled';
  const roBanner = canOperate() ? '' : '<div class="notice warn" style="margin-bottom:12px">当前身份为实习研发（只读），只能查看设置，不能修改或测试连接。</div>';
  let body = '';

  if (section === 'general') {
    const g = data.general;
    const days = [1, 3, 7, 14, 30]; if (!days.includes(Number(g.retention_days))) days.push(Number(g.retention_days)); days.sort((a, b) => a - b);
    body = `<h2>通用设置</h2><p class="desc">影响界面的默认行为与历史检测样本的保留周期，保存后立即生效并持久化。</p>
      <div class="form-stack">
        <div class="field"><label for="set-home">默认首页</label><select id="set-home" ${ro}>${[['overview', '运行概览'], ['monitor', '服务监测'], ['incidents', '故障事件']].map(([v, l]) => `<option value="${v}" ${g.home_view === v ? 'selected' : ''}>${l}</option>`).join('')}</select><div class="hint">访问站点根路径或空路由时进入的页面；当前默认：运行概览。</div></div>
        <div class="field"><label for="set-time">时间显示</label><select id="set-time" ${ro}><option value="local" ${g.time_display === 'local' ? 'selected' : ''}>浏览器本地时间</option><option value="utc" ${g.time_display === 'utc' ? 'selected' : ''}>UTC 时间</option></select><div class="hint">所有页面与事件详情中的时间按该设置统一展示。</div></div>
        <div class="field"><label for="set-retention">数据保留策略</label><select id="set-retention" ${ro}>${days.map(d => `<option value="${d}" ${Number(g.retention_days) === d ? 'selected' : ''}>保留最近 ${d} 天的检测样本</option>`).join('')}</select><div class="hint">超过保留期的检测记录会自动清理；故障事件、审批回执与审计日志不会被清理。</div></div>
        <div class="form-actions"><button class="btn primary" id="save-general" ${ro}>保存设置</button><span id="settings-flash"></span></div>
      </div>`;
  } else if (section === 'monitoring') {
    const m = data.monitoring;
    body = `<h2>监测策略</h2><p class="desc">新建监测服务时使用的默认阈值；已有服务保留各自保存的配置。每个服务也可以单独调整。</p>
      <div class="form-stack">
        <div class="field-row">
          <div class="field"><label for="set-interval">默认检测间隔（秒）</label><input type="number" id="set-interval" min="1" max="3600" value="${esc(m.interval_seconds)}" ${ro}/></div>
          <div class="field"><label for="set-timeout">默认超时时间（毫秒）</label><input type="number" id="set-timeout" min="100" max="60000" value="${esc(m.timeout_ms)}" ${ro}/></div>
        </div>
        <div class="field-row">
          <div class="field"><label for="set-fail">连续失败确认次数</label><input type="number" id="set-fail" min="1" max="10" value="${esc(m.failure_threshold)}" ${ro}/></div>
          <div class="field"><label for="set-recover">连续恢复确认次数</label><input type="number" id="set-recover" min="1" max="10" value="${esc(m.recovery_threshold)}" ${ro}/></div>
        </div>
        <div class="field" style="max-width:280px"><label for="set-latency">响应时间告警阈值（毫秒）</label><input type="number" id="set-latency" min="50" max="60000" value="${esc(m.latency_threshold_ms)}" ${ro}/><div class="hint">检测成功但响应时间超过该值，连续达到失败确认次数后判定为「响应缓慢」。</div></div>
        <div class="form-actions"><button class="btn primary" id="save-monitoring" ${ro}>保存设置</button><span id="settings-flash"></span></div>
      </div>`;
  } else if (section === 'sources') {
    const svcs = (mon && mon.items) || [];
    const allowed = !!(mon && mon.private_targets_allowed);
    body = `<h2>数据源接入</h2><p class="desc">当前版本实际接入的数据源如下；未实现的数据源不在本页展示，也不会用模拟数据冒充真实接入。</p>
      <div class="status-board">
        <div class="sb-row"><span class="k">HTTP / HTTPS 健康检查</span><span class="v"><span class="status ok"><i class="dot"></i>已接入 · 真实周期探测</span></span></div>
        <div class="sb-row"><span class="k">采集内容</span><span class="v">检测时间、响应时间、HTTP 状态码、是否成功、失败原因分类、连续失败与连续恢复次数</span></div>
        <div class="sb-row"><span class="k">不采集</span><span class="v">不保存响应正文，不发送 Cookie 或任何凭据，不跟随重定向</span></div>
        <div class="sb-row"><span class="k">目标安全策略</span><span class="v">仅检测用户明确添加的地址；默认拒绝本地与内网目标，需管理员通过 OPS_MONITOR_ALLOW_PRIVATE 或 OPS_MONITOR_ALLOWED_HOSTS 显式放行${allowed ? '（当前已放行本机/内网）' : '（当前未放行本机/内网）'}</span></div>
        <div class="sb-row"><span class="k">已接入监测服务</span><span class="v">${svcs.length} 个真实服务 · <a href="#/monitor">前往服务监测</a></span></div>
      </div>
      <div class="notice plain" style="margin-top:14px">Prometheus、日志平台、发布系统等数据源尚未实现接入，因此不在此列出开关。真实监测事件目前仅依据 HTTP 健康检查证据做只读诊断，证据不足时会明确说明而不会虚构根因。</div>`;
  } else if (section === 'model') {
    const m = data.model; const p = data.runtime.planner; const sec = data.secrets;
    body = `<h2>模型配置</h2><p class="desc">离线规则诊断无需任何密钥即可运行；配置大模型后可用于演练环境的故障规划，模型调用失败或返回非法结构会自动降级回规则诊断。真实监测环境的只读诊断始终只依据真实探测证据，不调用大模型编造根因。</p>
      <div class="form-stack">
        <div class="field"><label for="set-provider">模型提供方</label><input type="text" id="set-provider" value="OpenAI 兼容接口" disabled/><div class="hint">当前仅实现 OpenAI 兼容的 /chat/completions 接口。</div></div>
        <div class="field"><label for="set-model-url">服务地址</label><input type="url" id="set-model-url" value="${esc(m.base_url || '')}" placeholder="https://api.openai.com/v1" ${ro}/></div>
        <div class="field"><label for="set-model-name">模型名称</label><input type="text" id="set-model-name" value="${esc(m.model || '')}" placeholder="例如 gpt-4o-mini" ${ro}/></div>
        <div class="field"><label for="set-model-mode">诊断模式</label><select id="set-model-mode" ${ro}><option value="rule" ${m.mode === 'rule' ? 'selected' : ''}>离线规则诊断（无需密钥，完全可复现）</option><option value="llm" ${m.mode === 'llm' ? 'selected' : ''}>大模型诊断（需要 API Key，失败自动降级）</option></select></div>
        <div class="status-board">
          <div class="sb-row"><span class="k">API Key</span><span class="v">${sec.llm_api_key ? '<span class="status ok"><i class="dot"></i>已配置</span>（环境变量 OPS_LLM_API_KEY，页面不回显）' : '<span class="status warn"><i class="dot"></i>未配置</span>（由管理员设置环境变量 OPS_LLM_API_KEY）'}</span></div>
          <div class="sb-row"><span class="k">当前生效模式</span><span class="v">${statusHtml(p.mode === 'llm' ? 'ok' : 'muted', p.mode === 'llm' ? '大模型诊断' : '离线规则诊断')}${p.mode === 'llm' ? ` · 模型 ${esc(p.model)}` : ''}</span></div>
          ${p.degrade_reason ? `<div class="sb-row"><span class="k">降级说明</span><span class="v">${esc(p.degrade_reason)}</span></div>` : ''}
        </div>
        <div id="model-test-result">${flashBox(state.modelResult, '', '连接失败：')}</div>
        <div class="form-actions"><button class="btn" id="test-model" ${ro}>测试连接</button><button class="btn primary" id="save-model" ${ro}>保存配置</button></div>
      </div>`;
  } else if (section === 'knowledge') {
    const m = data.mcp; const st = data.runtime.mcp; const sec = data.secrets;
    const modeCards = [
      ['off', '关闭', '不连接知识库，规范检索使用内置应急规范兜底。'],
      ['demo', '内置演示模式', '连接仓库内置的「言据」模拟 MCP 服务，适合离线演示与验证。'],
      ['http', 'HTTP 模式', '连接真实的言据 Streamable HTTP MCP 服务，填写服务地址即可。'],
      ['stdio', '本地 stdio 模式', '使用管理员预先配置的受信任本地命令（环境变量 YANJU_MCP_CMD）；网页不能提交任意本地命令。'],
    ].map(([v, t, d]) => `<label class="radio-item"><input type="radio" name="kb-mode" value="${v}" ${m.mode === v ? 'checked' : ''} ${ro}/><div><div class="rtitle">${t}</div><div class="rdesc">${d}</div></div></label>`).join('');
    const stdioConfigured = !!(state.settings && state.settings.secrets && state.settings.secrets.mcp_stdio_configured);
    const kbRes = state.kbResult ? `<div class="test-result ${state.kbResult.ok ? 'ok' : 'err'}">${esc(state.kbResult.message)}</div>` : '';
    body = `<h2>知识库连接</h2><p class="desc">「言据」MCP 用于在变更与规范专家取证时检索企业故障 SLA 与应急规范。未配置或不可达时自动降级到内置规范，并在事件证据中标记「已降级」。</p>
      <div class="form-stack">
        <div class="field"><span class="field-label">连接模式</span><div class="radio-list">${modeCards}</div></div>
        <div class="field" id="kb-endpoint-field"><label for="kb-endpoint">HTTP 服务地址</label><input type="url" id="kb-endpoint" value="${esc(m.mode === 'http' ? (m.endpoint || '') : '')}" placeholder="http://127.0.0.1:8848/mcp" ${ro}/><div class="hint">仅 HTTP 模式需要填写，例如真实的言据 MCP 端点。</div></div>
        <div class="notice plain" id="kb-stdio-note">本地 stdio 模式只使用管理员预配置的受信任命令（环境变量 <b>YANJU_MCP_CMD</b>）：${data.secrets && data.secrets.mcp_stdio_configured ? '已配置' : '未配置'}。网页不允许输入任意命令，也不会执行普通用户提交的本地命令。访问令牌由环境变量 <b>YANJU_MCP_TOKEN</b> 提供：${sec.mcp_token ? '已配置' : '未配置'}。</div>
        <div class="status-board">
          <div class="sb-row"><span class="k">当前连接状态</span><span class="v">${st.connected ? `<span class="status ok"><i class="dot"></i>已连接${st.server ? ' · ' + esc(st.server) : ''}</span>` : `<span class="status ${st.configured || (m.mode && m.mode !== 'off') ? 'warn' : 'muted'}"><i class="dot"></i>${m.mode === 'off' ? '已关闭' : '未连接'}</span>`}</span></div>
          <div class="sb-row"><span class="k">可用工具</span><span class="v">${(st.tools || []).length ? esc((st.tools || []).join('、')) : '—'}</span></div>
          <div class="sb-row"><span class="k">失败降级说明</span><span class="v">${st.last_error ? esc(st.last_error) : '连接正常时无降级；不可达时自动使用内置规范并在事件证据中显示「已降级」'}</span></div>
        </div>
        <div id="kb-result">${kbRes}</div>
        <div class="form-actions"><button class="btn primary" id="kb-save" ${ro}>保存并测试连接</button></div>
      </div>`;
  } else if (section === 'approval') {
    const a = data.approval;
    body = `<h2>审批策略</h2><p class="desc">控制受控变更审批单的有效期与参数安全边界。审批有效期修改后对新创建的审批单立即生效。</p>
      <div class="form-stack">
        <div class="field" style="max-width:300px"><label for="set-ttl">审批有效期（秒）</label><input type="number" id="set-ttl" min="30" max="86400" value="${esc(a.ttl_seconds)}" ${ro}/><div class="hint">范围 30 ~ 86400 秒（默认 900 秒 = 15 分钟）。超时未决策的审批单自动作废，陈旧审批无法执行。</div></div>
        <div class="status-board">
          <div class="sb-row"><span class="k">限流阈值边界</span><span class="v">只能调整到 ${a.bounds.rate_limit_qps[0]} ~ ${a.bounds.rate_limit_qps[1]} QPS 之间</span></div>
          <div class="sb-row"><span class="k">回滚版本边界</span><span class="v">目标版本必须在目标服务的可回滚版本清单内，且不能等于当前运行版本</span></div>
          <div class="sb-row"><span class="k">目标服务锁定</span><span class="v">审批单创建时锁定目标服务与配置版本（ETag），不允许改到其他服务</span></div>
          <div class="sb-row"><span class="k">参数闸门</span><span class="v">未知字段一律拒绝；非法参数只拦截本次决策，审批单保持待审批可改正后重试</span></div>
        </div>
        <div class="form-actions"><button class="btn primary" id="save-approval" ${ro}>保存设置</button><span id="settings-flash"></span></div>
      </div>`;
  } else if (section === 'notifications') {
    const n = data.notifications;
    body = `<h2>通知渠道</h2><p class="desc">优先实现了飞书群机器人 Webhook 这一条能实际送达的通知渠道，用于真实故障事件创建/恢复与演练待审批提醒。</p>
      <div class="form-stack">
        <div class="status-board">
          <div class="sb-row"><span class="k">通知渠道</span><span class="v">飞书群机器人 Webhook</span></div>
          <div class="sb-row"><span class="k">Webhook 配置</span><span class="v">${n.feishu_configured ? '<span class="status ok"><i class="dot"></i>已配置</span>（管理员环境变量 OPS_FEISHU_WEBHOOK，页面不回显地址）' : '<span class="status warn"><i class="dot"></i>未配置</span>（请管理员设置环境变量 OPS_FEISHU_WEBHOOK）'}</span></div>
          <div class="sb-row"><span class="k">发送事件</span><span class="v">真实故障事件创建、真实事件恢复、演练待审批变更提醒；发送失败只记录审计，不影响主流程</span></div>
        </div>
        <div class="field"><label class="check"><input type="checkbox" id="set-notify-enabled" ${n.feishu_enabled ? 'checked' : ''} ${ro}/>启用飞书通知</label></div>
        ${state.notifyResult ? `<div class="test-result ${state.notifyResult.ok ? 'ok' : 'err'}">${esc(state.notifyResult.message)}</div>` : ''}
        <div class="form-actions"><button class="btn" id="test-notify" ${ro}>发送测试通知</button><button class="btn primary" id="save-notify" ${ro}>保存设置</button></div>
      </div>`;
  } else if (section === 'about') {
    const comps = (about && about.components) || {};
    body = `<h2>关于值守</h2><p class="desc">值守 OpsCopilot 是面向研发团队的智能服务监测、多 Agent 故障诊断与高危变更受控执行平台。</p>
      <div class="status-board">
        <div class="sb-row"><span class="k">产品版本</span><span class="v mono">v${esc((about && about.version) || '2.0.0')}</span></div>
        <div class="sb-row"><span class="k">运行模式</span><span class="v">${esc((about && about.runtime_mode) || '单进程')}</span></div>
        ${Object.keys(comps).map(k => `<div class="sb-row"><span class="k">${esc(comps[k].name || k)}</span><span class="v">${statusHtml(comps[k].ok ? 'healthy' : 'muted', comps[k].ok ? '正常' : '未就绪')} <span class="helper">${esc(comps[k].detail || '')}</span></span></div>`).join('')}
      </div>
      <div class="notice plain" style="margin-top:14px">真实监测数据与故障演练数据严格隔离：真实服务指标只来自实际 HTTP 探测并单独统计；演练结果仅用于能力验证与培训，不会计入真实可用率。</div>`;
  }

  root.innerHTML = `
    <div class="page-head"><div><h1 class="page-title">系统设置</h1><p class="page-sub">所有提供给用户操作的设置项都会真实生效，保存后持久化到本地数据库，重启后自动恢复。密钥类配置只从环境变量读取，页面只显示是否已配置。</p></div></div>
    ${roBanner}
    <div class="settings-layout">
      <nav class="settings-nav" aria-label="设置分类">${SETTINGS_SECTIONS.map(([k, l]) => `<button data-sec="${k}" class="${k === section ? 'active' : ''}">${l}</button>`).join('')}</nav>
      <section class="settings-panel">${body}</section>
    </div>`;
  $$('[data-sec]', root).forEach(b => b.addEventListener('click', () => navigate(`#/settings/${b.dataset.sec}`)));

  const showErr = (e) => { toast(e.message || String(e), 'err'); const f = $('#settings-flash'); if (f) f.innerHTML = `<span style="color:var(--danger);font-size:12px">${esc(e.message || String(e))}</span>`; };

  const saveGeneral = $('#save-general');
  if (saveGeneral) saveGeneral.addEventListener('click', async () => {
    try {
      const r = await api('/api/settings/general', { method: 'PUT', body: { values: { home_view: $('#set-home').value, time_display: $('#set-time').value, retention_days: Number($('#set-retention').value) }, ...actorPayload() } });
      state.settings = r.settings; toast('通用设置已保存并立即生效'); await renderRoute();
    } catch (e) { showErr(e); }
  });
  const saveMonitoring = $('#save-monitoring');
  if (saveMonitoring) saveMonitoring.addEventListener('click', async () => {
    try {
      const r = await api('/api/settings/monitoring', { method: 'PUT', body: { values: { interval_seconds: Number($('#set-interval').value), timeout_ms: Number($('#set-timeout').value), failure_threshold: Number($('#set-fail').value), recovery_threshold: Number($('#set-recover').value), latency_threshold_ms: Number($('#set-latency').value) }, ...actorPayload() } });
      state.settings = r.settings; toast('监测策略已保存，新建服务将采用这些默认值'); await renderRoute();
    } catch (e) { showErr(e); }
  });
  const testModel = $('#test-model');
  if (testModel) testModel.addEventListener('click', async () => {
    testModel.disabled = true; testModel.textContent = '测试中…';
    try {
      const res = await api('/api/settings/model/test', { method: 'POST', body: { base_url: $('#set-model-url').value.trim(), model: $('#set-model-name').value.trim(), ...actorPayload() } });
      state.modelResult = res.ok ? { ok: true, message: `连接成功 · 模型 ${res.model} · 耗时 ${res.latency_ms} ms` } : { ok: false, message: res.error || '连接失败' };
    } catch (e) { state.modelResult = { ok: false, message: e.message }; }
    await renderRoute();
  });
  const saveModel = $('#save-model');
  if (saveModel) saveModel.addEventListener('click', async () => {
    try {
      state.modelResult = null;
      const r = await api('/api/settings/model', { method: 'PUT', body: { values: { mode: $('#set-model-mode').value, base_url: $('#set-model-url').value.trim(), model: $('#set-model-name').value.trim() }, ...actorPayload() } });
      state.settings = r.settings;
      const p = r.settings.runtime.planner;
      toast(p.mode === 'llm' ? `模型配置已保存，当前生效：大模型诊断（${p.model}）` : (p.requested_mode === 'llm' ? '模型配置已保存，但未配置 API Key，已降级为离线规则诊断' : '模型配置已保存，当前使用离线规则诊断'));
      await renderRoute();
    } catch (e) { showErr(e); }
  });
  const kbSave = $('#kb-save');
  if (kbSave) {
    const radios = $$('input[name="kb-mode"]', root);
    const toggleKb = () => { const val = (radios.find(r => r.checked) || {}).value; const f = $('#kb-endpoint-field'); if (f) f.style.display = val === 'http' ? '' : 'none'; };
    radios.forEach(r => r.addEventListener('change', toggleKb)); toggleKb();
    kbSave.addEventListener('click', async () => {
      const mode = (radios.find(r => r.checked) || {}).value || 'off';
      const endpoint = mode === 'http' ? $('#kb-endpoint').value.trim() : '';
      kbSave.disabled = true; kbSave.textContent = '测试连接中…';
      try {
        const res = await api('/api/settings/mcp/connect', { method: 'POST', body: { mode, endpoint, ...actorPayload() } });
        if (res.ok) {
          state.kbResult = { ok: true, message: `已保存并连接成功：${res.status.server || mode} · 可用工具 ${ (res.tools || []).length } 个` };
          state.settings = res.settings || state.settings;
          toast('知识库连接配置已保存');
        } else {
          state.kbResult = { ok: false, message: `连接失败：${res.error || '未知错误'}` };
          toast('知识库连接失败，详见页面提示', 'err');
        }
        await renderRoute();
      } catch (e) { state.kbResult = { ok: false, message: e.message }; toast(e.message, 'err'); await renderRoute(); }
    });
  }
  const saveApproval = $('#save-approval');
  if (saveApproval) saveApproval.addEventListener('click', async () => {
    try {
      const r = await api('/api/settings/approval', { method: 'PUT', body: { values: { ttl_seconds: Number($('#set-ttl').value) }, ...actorPayload() } });
      state.settings = r.settings; toast(`审批有效期已保存，新建审批单有效期为 ${r.settings.approval.ttl_seconds} 秒`); await renderRoute();
    } catch (e) { showErr(e); }
  });
  const saveNotify = $('#save-notify');
  if (saveNotify) saveNotify.addEventListener('click', async () => {
    try {
      const r = await api('/api/settings/notifications', { method: 'PUT', body: { values: { feishu_enabled: $('#set-notify-enabled').checked }, ...actorPayload() } });
      state.settings = r.settings; toast($('#set-notify-enabled').checked ? '已启用飞书通知' : '已关闭飞书通知'); await renderRoute();
    } catch (e) { showErr(e); }
  });
  const testNotify = $('#test-notify');
  if (testNotify) testNotify.addEventListener('click', async () => {
    testNotify.disabled = true; testNotify.textContent = '发送中…';
    try {
      const res = await api('/api/settings/notifications/test', { method: 'POST', body: actorPayload() });
      state.notifyResult = res.ok ? { ok: true, message: '测试通知已发送成功，请检查飞书群消息' } : { ok: false, message: `发送失败：${res.error || '未知错误'}` };
    } catch (e) { state.notifyResult = { ok: false, message: e.message }; }
    await renderRoute();
  });
}
