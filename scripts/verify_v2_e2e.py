# -*- coding: utf-8 -*-
"""值守 OpsCopilot v2.0 浏览器端到端验收脚本。

流程：启动隔离的本地可控 HTTP 靶标（正常/缓慢/超时/错误/恢复）与独立数据库的 FastAPI 服务，
用无头 Chrome 真实操作界面，覆盖桌面 1440×900 与手机 390×844，截图保存到 data/v2_shots/（不提交）。
用法：E:\\venvs\\yanju311\\Scripts\\python.exe scripts/verify_v2_e2e.py
"""
import asyncio
import base64
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from tests.support import ControlledTarget  # noqa: E402

PYTHON = sys.executable
PORT = 8021
BASE = f"http://127.0.0.1:{PORT}/"
DB_PATH = ROOT / "data" / "v2_e2e.db"
SHOT_DIR = ROOT / "data" / "v2_shots"
CDP_PORT = 9248
CHROME_CANDIDATES = [os.environ.get("CHROME_PATH", ""), r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"]


def find_chrome() -> str:
    for p in CHROME_CANDIDATES:
        if p and Path(p).exists():
            return p
    raise SystemExit("未找到 Chrome，请设置 CHROME_PATH")


def api_get(path: str):
    with urllib.request.urlopen(BASE.rstrip("/") + path, timeout=5) as r:
        return json.loads(r.read().decode("utf-8"))


async def main() -> int:
    import websockets

    SHOT_DIR.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(DB_PATH) + suffix)
        if p.exists():
            p.unlink()
    profile = ROOT / "data" / "v2_chrome"
    if profile.exists():
        shutil.rmtree(profile, ignore_errors=True)

    target = ControlledTarget()
    env = os.environ.copy()
    for k in ("OPS_LLM_MODE", "OPS_LLM_API_KEY", "OPS_LLM_MODEL", "OPS_LLM_BASE_URL", "YANJU_MCP_URL", "YANJU_MCP_CMD", "YANJU_MCP_TOKEN", "OPS_MCP_DEMO", "OPS_FEISHU_WEBHOOK", "OPS_APPROVAL_TTL_SECONDS"):
        env.pop(k, None)
    env.update({"OPS_DB_PATH": str(DB_PATH), "OPS_MONITOR_ALLOW_PRIVATE": "1", "OPS_MONITOR_TICK": "0.2", "PYTHONWARNINGS": "ignore", "PYTHONIOENCODING": "utf-8"})
    log_path = ROOT / "data" / "v2_e2e_server.log"
    log_file = open(log_path, "w", encoding="utf-8")
    server = subprocess.Popen([PYTHON, "-m", "uvicorn", "api.app:app", "--host", "127.0.0.1", "--port", str(PORT)], cwd=str(ROOT), env=env, stdout=log_file, stderr=subprocess.STDOUT)
    chrome = None
    failures = []
    passed = []

    def record(name: str, ok: bool, detail: str = ""):
        if ok:
            passed.append(name)
            print(f"  PASS  {name}")
        else:
            failures.append({"step": name, "detail": detail[:300]})
            print(f"  FAIL  {name}  {detail[:200]}")

    try:
        ok_server = False
        for _ in range(80):
            try:
                h = api_get("/health")
                if h.get("status") == "ok":
                    ok_server = True
                    break
            except Exception:
                await asyncio.sleep(0.25)
        if not ok_server:
            print("服务未就绪，日志：")
            print(log_path.read_text(encoding="utf-8", errors="replace")[-2000:])
            return 1

        chrome = subprocess.Popen([find_chrome(), "--headless=new", "--disable-gpu", "--no-sandbox", "--remote-debugging-port=%d" % CDP_PORT, "--user-data-dir=%s" % profile, "--window-size=1440,900", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        targets = None
        for _ in range(80):
            try:
                targets = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/list", timeout=2).read())
                if any(t.get("type") == "page" for t in targets):
                    break
            except Exception:
                await asyncio.sleep(0.25)
        ws_url = next(t["webSocketDebuggerUrl"] for t in targets if t.get("type") == "page")
        events = []
        seq = [0]

        async with websockets.connect(ws_url, max_size=40 * 1024 * 1024) as ws:
            async def call(method, params=None):
                seq[0] += 1
                cid = seq[0]
                await ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
                while True:
                    msg = json.loads(await ws.recv())
                    if msg.get("id") == cid:
                        if "error" in msg:
                            raise RuntimeError(f"{method}: {msg['error']}")
                        return msg.get("result", {})
                    if msg.get("method") in ("Runtime.exceptionThrown", "Log.entryAdded"):
                        events.append(msg)

            async def js(expr):
                res = await call("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True})
                if res.get("exceptionDetails"):
                    raise RuntimeError("JS 异常: " + str(res["exceptionDetails"].get("text") or res["exceptionDetails"]))
                return (res.get("result") or {}).get("value")

            async def wait_for(expr, timeout=8.0):
                deadline = time.time() + timeout
                while time.time() < deadline:
                    try:
                        if await js(f"!!({expr})"):
                            return True
                    except Exception:
                        pass
                    await asyncio.sleep(0.15)
                return False

            async def wait_text(text, timeout=8.0):
                return await wait_for(f"document.body && document.body.innerText.includes({json.dumps(text, ensure_ascii=False)})", timeout)

            async def shot(name):
                data = await call("Page.captureScreenshot", {"format": "png"})
                (SHOT_DIR / name).write_bytes(base64.b64decode(data["data"]))
                print(f"  截图 data/v2_shots/{name}")

            async def click(sel):
                return await js(f"(()=>{{const el=document.querySelector({json.dumps(sel)}); if(!el) return false; el.click(); return true;}})()")

            async def set_val(sel, value):
                return await js(f"(()=>{{const el=document.querySelector({json.dumps(sel)}); if(!el) return false; el.value={json.dumps(value, ensure_ascii=False)}; el.dispatchEvent(new Event('input',{{bubbles:true}})); el.dispatchEvent(new Event('change',{{bubbles:true}})); return true;}})()")

            async def nav(hash):
                await js(f"(()=>{{if(location.hash==={json.dumps(hash)}) renderRoute(); else location.hash={json.dumps(hash)}; return true;}})()")
                await asyncio.sleep(0.35)

            async def overflow():
                return await js("document.documentElement.scrollWidth - window.innerWidth")

            async def page_errors():
                errs = await js("window.__errs || []")
                return errs if isinstance(errs, list) else []

            await call("Page.enable")
            await call("Runtime.enable")
            await call("Log.enable")
            await call("Page.addScriptToEvaluateOnNewDocument", {"source": "window.__errs=[];window.addEventListener('error',e=>window.__errs.push('error: '+e.message));window.addEventListener('unhandledrejection',e=>window.__errs.push('reject: '+String((e.reason&&e.reason.message)||e.reason)));"})
            await call("Emulation.setDeviceMetricsOverride", {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
            await call("Page.navigate", {"url": BASE})

            print("\n[1] 首屏与空状态")
            record("默认进入运行概览", await wait_text("还没有监测服务", 12), await js("document.body.innerText.slice(0,200)"))
            record("空状态展示两个入口", await js("!!document.querySelector('#ov-add') && !!document.querySelector('#ov-drill')"))
            record("空状态监测统计为 0", await js("Array.from(document.querySelectorAll('.summary-item')).map(x=>x.innerText.replace(/\\s+/g,' ')).join('|').includes('监测服务 0')"))
            record("桌面首屏零横向溢出", (await overflow()) <= 1, str(await overflow()))
            await shot("01_overview_empty_1440.png")

            print("\n[2] 添加真实监测服务")
            await click("#ov-add")
            record("打开添加服务抽屉", await wait_for("!!document.querySelector('#svc-form')"))
            await set_val("#svc-name", "订单服务健康检查")
            await set_val("#svc-desc", "本地隔离可控靶标")
            await set_val("#svc-env", "测试")
            await set_val("#svc-url", target.url)
            await set_val("#svc-method", "GET")
            await set_val("#svc-expected", "200")
            await set_val("#svc-interval", "1")
            await set_val("#svc-timeout", "1500")
            await set_val("#svc-latency", "900")
            await set_val("#svc-fail", "2")
            await set_val("#svc-recover", "2")
            await click("#svc-test-btn")
            record("测试连接真实成功", await wait_for("!!document.querySelector('#svc-test-result .test-result.ok')", 8), await js("(document.querySelector('#svc-test-result')||{}).innerText||''"))
            await shot("02_add_service_drawer_1440.png")
            await click("#svc-save-btn")
            record("保存服务后返回服务监测", await wait_for("location.hash==='#/monitor' && !!document.querySelector('#view-root table.data')", 8))
            svcs = []
            for _ in range(40):
                svcs = api_get("/api/monitor/services")["items"]
                if svcs and svcs[0]["status"] == "healthy":
                    break
                await asyncio.sleep(0.25)
            record("后台调度自动完成真实检测并变为正常", bool(svcs) and svcs[0]["status"] == "healthy", str(svcs[:1])[:200])
            svc_id = svcs[0]["id"]

            print("\n[3] 运行概览与服务详情")
            await nav("#/overview")
            await asyncio.sleep(0.4)
            record("概览展示真实正常服务", await wait_text("订单服务健康检查", 8) and "正常服务 1" in (await js("document.body.innerText.replace(/\\s+/g,' ')")))
            record("概览迷你趋势来自真实样本", await js("!!document.querySelector('#view-root table.data .spark svg')"))
            await js("renderRoute()")
            await wait_text("订单服务健康检查", 6)
            await shot("03_overview_healthy_1440.png")
            await nav(f"#/monitor/{svc_id}")
            await wait_for("!!document.querySelector('#view-root svg[aria-label=\"响应时间趋势图\"]')", 8)
            record("服务详情展示真实趋势图", await js("!!document.querySelector('#view-root svg[aria-label=\"响应时间趋势图\"]')"))
            detail_text = await js("document.querySelector('#view-root').innerText")
            record("服务详情可用率为实际历史数据", ("100.0%" in detail_text or "100%" in detail_text) and "次实际检测" in detail_text)
            record("服务详情有真实检测记录", await wait_for("document.querySelectorAll('#view-root table.data tbody tr').length >= 1"))
            await shot("04_service_detail_1440.png")

            print("\n[4] 真实故障自动发现与只读诊断")
            target.set_mode("error")
            incs = []
            for _ in range(60):
                incs = api_get("/api/incidents?environment=real&limit=20")["items"]
                if incs and incs[0]["lifecycle"] in ("awaiting_human", "observing", "recovered"):
                    break
                await asyncio.sleep(0.25)
            record("连续失败自动创建真实故障事件", bool(incs) and incs[0]["environment"] == "real", str(incs[:1])[:240])
            inc_id = incs[0]["id"] if incs else ""
            await nav("#/overview")
            await js("renderRoute()")
            await wait_text("需要处理", 6)
            await asyncio.sleep(0.6)
            ov_text = await js("document.body.innerText.replace(/\\s+/g,' ')")
            record("概览反映异常服务与待处理事件", "异常服务 1" in ov_text and "待处理事件 1" in ov_text, ov_text[:300])
            await shot("05_overview_incident_1440.png")
            await nav(f"#/incidents/{inc_id}")
            await wait_for("document.body.innerText.includes('诊断结论')", 8)
            diag = await js("document.querySelector('#view-root .diag-text').innerText")
            record("真实诊断明确说明证据不足不虚构根因", "不足以判断具体根因" in diag and "HTTP" in diag, diag[:160])
            forbidden = [w for w in ("内存泄漏", "OOM", "慢 SQL", "慢SQL", "连接池耗尽", "FullGC", "数据库连接池") if w.lower() in diag.lower()]
            record("诊断未编造具体根因", not forbidden, str(forbidden))
            record("真实环境无批准执行按钮", not await js("Array.from(document.querySelectorAll('button')).some(b=>b.innerText.includes('批准并执行'))"))
            record("真实环境右侧提供人工处置入口", await js("!!document.querySelector('#real-recheck') && !!document.querySelector('#real-ack') && !!document.querySelector('#real-close')"))
            await shot("06_incident_real_overview_1440.png")
            await set_val("#real-note", "已通知支付团队排查应用日志")
            await click("#real-ack")
            record("真实事件可人工确认", await wait_text("已确认", 8), await js("document.querySelector('#view-root .detail-side').innerText.slice(0,200)"))
            await click('[data-tab="evidence"]')
            await wait_for("!!document.querySelector('#view-root .expert')", 8)
            await js("document.querySelectorAll('#view-root .expert').forEach(d=>d.open=true); true")
            await asyncio.sleep(0.4)
            record("排查证据按专家纵向展示并含原始返回值", await js("document.querySelectorAll('#view-root .expert').length>=2 && !!document.querySelector('#view-root details.raw')"))
            await shot("07_incident_real_evidence_1440.png")
            await click('[data-tab="safety"]')
            await wait_for("!!document.querySelector('#view-root .review')", 8)
            await shot("08_incident_real_safety_1440.png")
            await click('[data-tab="execution"]')
            await wait_for("document.body.innerText.includes('不提供回滚')", 8)
            await shot("09_incident_real_execution_1440.png")
            await nav(f"#/incidents/{inc_id}?tab=evidence")
            await wait_for("document.body.innerText.includes('工具使用与权限隔离')", 8)
            await call("Page.reload")
            await asyncio.sleep(0.8)
            record("刷新后恢复当前事件与证据标签页", await wait_for("document.querySelector('#view-root .tab-btn.active') && document.querySelector('#view-root .tab-btn.active').innerText.includes('排查证据')", 10) and await js("document.body.innerText.includes('真实监测')"))

            print("\n[5] 真实恢复确认")
            target.set_mode("ok")
            recovered = None
            for _ in range(60):
                data = api_get(f"/api/incidents/{inc_id}")["incident"]
                if data["lifecycle"] == "recovered":
                    recovered = data
                    break
                await asyncio.sleep(0.25)
            record("连续成功后事件自动更新为已恢复", bool(recovered) and recovered["lifecycle"] == "recovered", str(recovered["lifecycle"] if recovered else ""))
            await nav(f"#/incidents/{inc_id}")
            await wait_for("document.body.innerText.includes('已恢复')", 8)
            await shot("10_incident_real_recovered_1440.png")

            print("\n[6] 故障演练：红蓝审查、批准执行、幂等、版本冲突、拒绝")
            await nav("#/drill")
            await wait_for("document.querySelectorAll('[data-run]').length===8", 8)
            record("故障演练展示八个剧本", await js("document.querySelectorAll('[data-run]').length===8"))
            await shot("11_drill_1440.png")
            await click('[data-run="multi_service_cascade"]')
            record("演练启动后跳转统一事件详情", await wait_for("location.hash.startsWith('#/incidents/inc-')", 15) and await wait_for("document.body.innerText.includes('模拟演练')", 10))
            await wait_for("!!document.querySelector('.approval-panel')", 10)
            record("演练事件明确标注模拟演练", "模拟演练" in (await js("document.body.innerText")))
            await shot("12_incident_drill_overview_1440.png")
            drill_inc = await js("location.hash.replace('#/incidents/','').split('?')[0]")
            await click('[data-tab="evidence"]')
            await wait_for("document.querySelectorAll('#view-root .expert').length>=3", 10)
            await js("document.querySelectorAll('#view-root .expert').forEach(d=>d.open=true); true")
            await asyncio.sleep(0.4)
            await shot("13_incident_drill_evidence_1440.png")
            await click('[data-tab="safety"]')
            await wait_for("document.body.innerText.includes('第一轮方案') && document.body.innerText.includes('审查驳回') && document.body.innerText.includes('审查通过')", 8)
            safety_text = await js("document.querySelector('#view-root').innerText")
            record("安全审查展示驳回修正与审查通过", "第一轮方案" in safety_text and "审查驳回" in safety_text and "审查通过" in safety_text)
            record("安全审查主文案无原始英文工具名", "rollback_release" not in safety_text.split("查看原始方案参数")[0])
            await shot("14_incident_drill_safety_1440.png")
            await click('[data-tab="overview"]')
            await wait_for("!!document.querySelector('.approval-panel [data-decide=\"approve\"]')", 8)
            await shot("15_incident_drill_approval_1440.png")
            before_ver = api_get("/services")["services"]["payment-service"]["config_version"]
            await click('.approval-panel [data-decide="approve"]')
            record("批准并执行成功并显示复检结果", await wait_for("document.body.innerText.includes('变更已执行')", 12), await js("document.body.innerText.slice(-200)"))
            await asyncio.sleep(0.5)
            apr_after = api_get(f"/api/incidents/{drill_inc}")["incident"]
            record("事件状态更新为已恢复且审批为已执行", apr_after["lifecycle"] == "recovered" and apr_after["approval"]["status"] == "executed", str(apr_after["lifecycle"]) + "/" + str(apr_after["approval"]["status"]))
            await shot("16_incident_drill_executed_1440.png")
            await click('[data-tab="execution"]')
            await wait_for("document.body.innerText.includes('执行前后指标对比')", 8)
            await shot("17_incident_drill_execution_1440.png")
            await click('[data-tab="overview"]')
            await wait_for("!!document.querySelector('.approval-panel')", 8)
            # 重复提交幂等
            await js("document.querySelectorAll('.approval-panel details.side-more').forEach(d=>d.open=true); true")
            await click('.approval-panel [data-side-replay]')
            record("重复提交命中幂等回执", await wait_for("document.querySelector('#toast') && document.querySelector('#toast').innerText.includes('命中幂等键')", 8), await js("(document.querySelector('#toast')||{}).innerText||''"))
            after_replay = api_get("/services")["services"]["payment-service"]["config_version"]
            record("重复提交未产生二次变更", after_replay == before_ver + 1, f"{before_ver} -> {after_replay}")

            # 版本漂移
            await nav("#/drill")
            await wait_for("document.querySelectorAll('[data-run]').length===8", 8)
            await click('[data-run="stale_version_conflict"]')
            await wait_for("!!document.querySelector('.approval-panel [data-decide=\"approve\"]')", 15)
            await js("document.querySelectorAll('.approval-panel details.side-more').forEach(d=>d.open=true); true")
            await click('.approval-panel [data-side-drift]')
            await asyncio.sleep(0.6)
            await click('.approval-panel [data-decide="approve"]')
            record("审批期间版本漂移被硬拦截", await wait_text("配置版本已变化", 10), await js("(document.querySelector('.approval-panel')||{}).innerText||''"))
            await asyncio.sleep(0.4)
            await shot("18_version_conflict_1440.png")

            # 拒绝
            await nav("#/drill")
            await wait_for("document.querySelectorAll('[data-run]').length===8", 8)
            await click('[data-run="bad_release_slow_sql"]')
            await wait_for("!!document.querySelector('.approval-panel [data-decide=\"reject\"]')", 15)
            await click('.approval-panel [data-decide="reject"]')
            record("审批拒绝后事件回到待人工处理而非已恢复", await wait_text("变更已被拒绝", 10) and "待人工处理" in (await js("document.body.innerText")), await js("document.querySelector('#view-root .detail-title-row').innerText"))
            await shot("19_rejected_1440.png")

            # 留一张待审批单用于审批中心
            await nav("#/drill")
            await wait_for("document.querySelectorAll('[data-run]').length===8", 8)
            await click('[data-run="traffic_spike_no_limit"]')
            await wait_for("!!document.querySelector('.approval-panel [data-decide=\"approve\"]')", 15)

            print("\n[7] 审批中心、审计、设置")
            await nav("#/approvals")
            await wait_for("document.querySelectorAll('#view-root table.data tbody tr').length>=1", 10)
            record("审批中心列出待审批分类", "待审批" in (await js("document.body.innerText")))
            await shot("20_approvals_pending_1440.png")
            await click("#view-root table.data tbody tr")
            await wait_for("!!document.querySelector('.drawer')", 8)
            drawer_text = await js("document.querySelector('.drawer').innerText")
            record("审批详情抽屉展示差异、影响、风险、版本锁与剩余时间", all(k in drawer_text for k in ("变更前后差异", "影响说明", "风险说明", "配置版本锁", "审批剩余时间", "实际参数")))
            await shot("21_approval_drawer_1440.png")
            await click(".drawer [data-drawer-close]")
            await asyncio.sleep(0.5)

            await nav("#/audit")
            await wait_for("document.querySelectorAll('#view-root .audit-row').length>=1", 10)
            first_summary = await js("document.querySelector('#view-root .audit-summary').innerText")
            record("审计默认展示自然中文摘要", bool(first_summary) and not first_summary.strip().startswith("{") and "{" not in first_summary, first_summary)
            raw_folded = await js("Array.from(document.querySelectorAll('#view-root details.audit-raw')).every(d=>!d.open)")
            record("审计原始数据默认折叠", raw_folded)
            await shot("22_audit_1440.png")
            await set_val("#aud-env", "real")
            await wait_for("location.hash.includes('environment=real')", 6)
            await asyncio.sleep(0.5)
            await js("renderRoute()")
            await wait_for("document.querySelectorAll('#view-root .audit-row').length>=1", 8)
            await shot("23_audit_real_1440.png")

            await nav("#/settings/general")
            await wait_for("document.querySelector('#set-retention')", 8)
            await shot("24_settings_general_1440.png")
            await set_val("#set-retention", "14")
            await click("#save-general")
            record("通用设置保存并生效提示", await wait_for("document.querySelector('#toast').innerText.includes('通用设置已保存')", 8), await js("(document.querySelector('#toast')||{}).innerText||''"))
            await call("Page.reload")
            await asyncio.sleep(0.9)
            record("通用设置在刷新后保持", await wait_for("document.querySelector('#set-retention') && document.querySelector('#set-retention').value==='14'", 10))

            await nav("#/settings/monitoring")
            await wait_for("document.querySelector('#set-interval')", 8)
            await shot("25_settings_monitoring_1440.png")
            await nav("#/settings/sources")
            await wait_for("document.body.innerText.includes('HTTP / HTTPS 健康检查')", 8)
            await shot("26_settings_sources_1440.png")
            await nav("#/settings/model")
            await wait_for("document.querySelector('#set-model-mode')", 8)
            await click("#test-model")
            record("模型未配置密钥时测试连接明确失败原因", await wait_for("document.querySelector('#model-test-result .test-result.err')", 8) and "OPS_LLM_API_KEY" in (await js("document.querySelector('#model-test-result').innerText")), await js("(document.querySelector('#model-test-result')||{}).innerText||''"))
            await shot("27_settings_model_1440.png")
            await nav("#/settings/knowledge")
            await wait_for("!!document.querySelector('input[name=\"kb-mode\"]')", 8)
            await js("document.querySelector('input[name=\"kb-mode\"][value=\"demo\"]').click(); true")
            await click("#kb-save")
            record("知识库内置演示模式连接成功", await wait_for("document.body.innerText.includes('已保存并连接成功') && document.body.innerText.includes('已连接 · yanju-mock')", 15), await js("document.querySelector('.settings-panel').innerText.slice(0,500)"))
            await shot("28_settings_knowledge_1440.png")
            await nav("#/settings/approval")
            await wait_for("document.querySelector('#set-ttl')", 8)
            await set_val("#set-ttl", "600")
            await click("#save-approval")
            record("审批有效期设置保存", await wait_for("document.querySelector('#toast').innerText.includes('审批有效期已保存')", 8), await js("(document.querySelector('#toast')||{}).innerText||''"))
            await call("Page.reload")
            await asyncio.sleep(0.9)
            record("审批策略刷新后保持", await wait_for("document.querySelector('#set-ttl') && document.querySelector('#set-ttl').value==='600'", 10))
            await shot("29_settings_approval_1440.png")
            await nav("#/settings/notifications")
            await wait_for("document.querySelector('#test-notify')", 8)
            await click("#test-notify")
            record("通知渠道未配置 Webhook 时明确提示", await wait_for("document.querySelector('.settings-panel .test-result.err')", 8) and "OPS_FEISHU_WEBHOOK" in (await js("document.querySelector('.settings-panel').innerText")), await js("(document.querySelector('.settings-panel')||{}).innerText.slice(0,500)"))
            await shot("30_settings_notifications_1440.png")
            await nav("#/settings/about")
            await wait_for("document.body.innerText.includes('产品版本')", 8)
            about_text = await js("document.querySelector('.settings-panel').innerText")
            record("关于页面展示版本与组件状态", "v2.0.0" in about_text and "LangGraph" in about_text)
            await shot("31_settings_about_1440.png")

            print("\n[8] 手机 390×844 验收")
            await call("Emulation.setDeviceMetricsOverride", {"width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True})
            mobile_pages = [
                ("#/overview", "m01_overview_390.png", "运行概览"),
                (f"#/monitor/{svc_id}", "m02_monitor_detail_390.png", "响应时间趋势"),
                (f"#/incidents/{inc_id}", "m03_incident_real_390.png", "诊断结论"),
                (f"#/incidents/{drill_inc}", "m04_incident_drill_390.png", "事件概览"),
                ("#/approvals?category=executed", "m05_approvals_390.png", "变更审批"),
                ("#/settings/knowledge", "m06_settings_knowledge_390.png", "知识库连接"),
                ("#/audit", "m07_audit_390.png", "操作审计"),
            ]
            for hash_, shot_name, expect in mobile_pages:
                await nav(hash_)
                ok_text = await wait_text(expect, 10)
                await asyncio.sleep(0.5)
                ov = await overflow()
                record(f"手机视图 {expect} 正常渲染且无横向溢出", ok_text and ov <= 1, f"overflow={ov}")
                await shot(shot_name)

            # 控制台与页面异常
            errs = await page_errors()
            for ev in events:
                if ev.get("method") == "Runtime.exceptionThrown":
                    desc = (((ev.get("params") or {}).get("exceptionDetails") or {}).get("exception") or {}).get("description") or str((ev.get("params") or {}).get("exceptionDetails") or "")
                    errs.append("exception: " + str(desc)[:200])
                elif ev.get("method") == "Log.entryAdded":
                    entry = (ev.get("params") or {}).get("entry") or {}
                    if entry.get("level") == "error":
                        errs.append("log: " + str(entry.get("text") or "")[:200])
            record("全程零未处理控制台错误", not errs, "; ".join(map(str, errs))[:400])
            report = {"passed": len(passed), "failed": len(failures), "failures": failures, "errors": errs, "server_log_tail": ""}
            (SHOT_DIR / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    finally:
        if chrome is not None:
            try:
                chrome.terminate()
                chrome.wait(timeout=5)
            except Exception:
                try:
                    chrome.kill()
                except Exception:
                    pass
        try:
            server.terminate()
            server.wait(timeout=6)
        except Exception:
            try:
                server.kill()
            except Exception:
                pass
        log_file.close()
        target.stop()

    print(f"\n=== v2.0 浏览器验收：通过 {len(passed)} 项，失败 {len(failures)} 项 ===")
    for f in failures:
        print("FAIL:", f["step"], "|", f["detail"])
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
