/* 值守 OpsCopilot v2.0 · 应用启动与 Hash 路由 */
'use strict';

state.modelResult = null;
state.kbResult = null;
state.notifyResult = null;
state.settingsTab = 'general';

function setActiveNav(section) {
  const nav = section === 'settings' ? 'settings' : section;
  $$('.nav-item[data-nav]').forEach(a => a.classList.toggle('active', a.dataset.nav === nav));
}

async function renderRoute() {
  const seq = ++state.renderSeq;
  closeDrawer();
  const { segs, params } = parseHash();
  const root = $('#view-root');
  if (!segs.length) {
    const home = defaultHome();
    history.replaceState(null, '', '#/' + home);
    return renderRoute();
  }
  let section = segs[0];
  if (section === 'settings' && segs.length < 2) {
    history.replaceState(null, '', '#/settings/general');
    return renderRoute();
  }
  setActiveNav(section);
  root.innerHTML = '<div class="loading">正在加载…</div>';
  try {
    if (section === 'overview') await viewOverview(root, seq);
    else if (section === 'monitor') {
      if (segs[1]) await viewMonitorDetail(root, decodeURIComponent(segs[1]), params, seq);
      else await viewMonitorList(root, params, seq);
    } else if (section === 'incidents') {
      if (segs[1]) await viewIncidentDetail(root, decodeURIComponent(segs[1]), params, seq);
      else await viewIncidentList(root, params, seq);
    } else if (section === 'approvals') await viewApprovals(root, params, seq);
    else if (section === 'drill') await viewDrill(root, params, seq);
    else if (section === 'audit') await viewAudit(root, params, seq);
    else if (section === 'settings') await viewSettings(root, segs[1] || 'general', params, seq);
    else {
      root.innerHTML = `<div class="page-head"><div><h1 class="page-title">页面不存在</h1><p class="page-sub">没有找到这个视图，可能是链接已失效。</p></div></div><div class="empty"><h3>返回运行概览</h3><p>值守的控制台包含运行概览、服务监测、故障事件、变更审批、故障演练、操作审计与系统设置。</p><div class="actions"><a class="btn primary" href="#/overview">回到运行概览</a></div></div>`;
    }
    if (seq === state.renderSeq) window.scrollTo(0, 0);
  } catch (e) {
    if (seq !== state.renderSeq) return;
    root.innerHTML = `<div class="page-head"><div><h1 class="page-title">页面加载失败</h1><p class="page-sub">${esc(e.message || String(e))}</p></div></div><div class="error-box">无法加载当前页面内容，请确认值守服务正在运行后重试。<div style="margin-top:10px"><button class="btn sm" id="retry-btn">重试</button></div></div>`;
    const b = $('#retry-btn'); if (b) b.addEventListener('click', () => renderRoute());
  }
}

async function boot() {
  if (!['sre', 'admin', 'intern'].includes(state.role)) state.role = 'sre';
  const roleSel = $('#role-select');
  roleSel.value = state.role;
  roleSel.addEventListener('change', () => {
    state.role = roleSel.value;
    localStorage.setItem('ops.role', state.role);
    toast(`当前身份已切换为：${ROLE_FULL[state.role] || state.role}`);
    renderRoute();
  });
  try {
    state.settings = await api('/api/settings');
  } catch (e) {
    $('#view-root').innerHTML = `<div class="page-head"><div><h1 class="page-title">值守服务暂不可用</h1><p class="page-sub">${esc(e.message || String(e))}</p></div></div><div class="error-box">请确认已使用指定解释器启动 FastAPI 服务，然后刷新页面。</div>`;
    return;
  }
  window.addEventListener('hashchange', () => { renderRoute(); });
  setInterval(tickCountdowns, 1000);
  if (!location.hash || location.hash === '#' || location.hash === '#/') {
    history.replaceState(null, '', '#/' + defaultHome());
  }
  await renderRoute();
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();
