# -*- coding: utf-8 -*-
"""值守（OpsCopilot）大厂标准 E2E UI 冒烟验证脚本：真实浏览器跑通 8 条关键动线并截图。

依赖：本机 Chrome + websockets（复用 CDP 协议，不引入 Playwright）。
用法：
    python scripts/verify_ui.py            # 可复用已启动服务，或传 --auto-server 自动拉起独立测试实例
产出：
    data/ui_shots/*.png + 控制台错误清单 + 断言结果（失败时退出码 1）
"""
import argparse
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
SHOT_DIR = ROOT / "data" / "ui_shots"
DEFAULT_URL = os.environ.get("OPS_UI_URL", "http://127.0.0.1:8020/")
CHROME_CANDIDATES = [
    os.environ.get("CHROME_PATH", ""),
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
]


def find_chrome() -> str:
    for path in CHROME_CANDIDATES:
        if path and Path(path).exists():
            return path
    raise SystemExit("未找到 Chrome，可设置 CHROME_PATH 环境变量")


async def run_smoke(base_url: str, sync_docs: bool = False) -> int:
    import websockets

    SHOT_DIR.mkdir(parents=True, exist_ok=True)
    chrome = subprocess.Popen(
        [
            find_chrome(), "--headless=new", "--disable-gpu", "--no-sandbox",
            "--remote-debugging-port=9247", f"--user-data-dir={ROOT / 'data' / 'chrome_check'}",
            "--window-size=1440,920", "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    failures = []
    try:
        targets = None
        for _ in range(40):
            try:
                targets = json.loads(urllib.request.urlopen("http://127.0.0.1:9247/json/list", timeout=2).read())
                break
            except Exception:
                time.sleep(0.25)
        if not targets:
            raise SystemExit("Chrome 调试端口未就绪")
        ws_url = next(t["webSocketDebuggerUrl"] for t in targets if t.get("type") == "page")

        async with websockets.connect(ws_url, max_size=30 * 1024 * 1024) as ws:
            seq = [0]

            async def call(method, params=None):
                seq[0] += 1
                cid = seq[0]
                await ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
                while True:
                    msg = json.loads(await ws.recv())
                    if msg.get("id") == cid:
                        if "error" in msg:
                            raise RuntimeError(f"{method} -> {msg['error']}")
                        return msg.get("result", {})

            async def js(expr):
                res = await call("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True})
                return (res.get("result") or {}).get("value")

            async def shot(name):
                data = await call("Page.captureScreenshot", {"format": "png"})
                out_path = SHOT_DIR / name
                out_path.write_bytes(base64.b64decode(data["data"]))
                print(f"  截图 -> data/ui_shots/{name}")
                return out_path

            async def wait_text(text, timeout=6.0):
                deadline = time.time() + timeout
                while time.time() < deadline:
                    if await js(f"document.body.innerText.includes({json.dumps(text, ensure_ascii=False)})"):
                        return True
                    await asyncio.sleep(0.2)
                return False

            await call("Page.enable")
            await call("Runtime.enable")
            await call("Page.addScriptToEvaluateOnNewDocument", {
                "source": (
                    "window.__errs=[];"
                    "window.addEventListener('error',e=>window.__errs.push('error: '+e.message));"
                    "window.addEventListener('unhandledrejection',e=>window.__errs.push('reject: '+String((e.reason&&e.reason.message)||e.reason)));"
                )
            })
            await call("Emulation.setDeviceMetricsOverride", {
                "width": 1440, "height": 920, "deviceScaleFactor": 1, "mobile": False,
            })
            await call("Page.navigate", {"url": base_url})
            await asyncio.sleep(1.5)

            # ---- 1. 首屏（品牌 SVG + 4 服务健康 + MCP 入口） ----
            if not await wait_text("模拟集群"):
                failures.append("首屏未渲染模拟集群")
            if not await js("Boolean(document.querySelector('.brand-mark svg'))"):
                failures.append("首屏未渲染自定义品牌 SVG 图标")
            home_shot = await shot("01_boot.png")

            # ---- 2. 连接「言据」MCP（内置演示） ----
            await js("document.querySelector('#btn-mcp-entry').click(); true;")
            await asyncio.sleep(0.3)
            await js("document.querySelector('#mcp-mode-tabs button[data-mode=\"demo\"]').click();"
                     "document.querySelector('#btn-mcp-connect').click(); true;")
            if not await wait_text("连接成功", timeout=6):
                failures.append("言据 MCP 内置演示连接失败")
            await shot("02_mcp_connected.png")
            await js("document.querySelector('#btn-mcp-close').click(); true;")
            await asyncio.sleep(0.3)

            # ---- 3. 注入发版故障 → 挂起审批（校验言据规范依据 + Diff + TTL） ----
            await js("document.querySelector('#scenario-select').value='bad_release_slow_sql';"
                     "document.querySelector('#scenario-select').dispatchEvent(new Event('change'));"
                     "document.querySelector('#btn-run-scenario').click(); true;")
            if not await wait_text("高危操作 · 等待审批"):
                failures.append("注入故障后未出现挂起审批区")
            if not await wait_text("规范依据 · 言据 MCP"):
                failures.append("排查卡未展示言据 MCP 规范依据")
            if not await wait_text("版本变更"):
                failures.append("审批区未展示 Before/After 变更 Diff")
            if not await wait_text("剩余 "):
                failures.append("审批区未展示 TTL 倒计时")
            approval_shot = await shot("03_pending_approval.png")

            # ---- 4. 审批期篡改目标服务 → 参数闸门拦截且保持 pending ----
            await js("(() => { document.querySelector('#edit-args-details').open = true;"
                     "const ta = document.querySelector('#apr-args');"
                     "ta.value = JSON.stringify({service:'payment-service', target_version:'v1.9.1'}, null, 2);"
                     "ta.dispatchEvent(new Event('input'));"
                     "document.querySelector('#btn-approve').click(); })(); true;")
            if not await wait_text("参数闸门拦截", timeout=6):
                failures.append("篡改目标服务未被参数闸门拦截")
            if not await wait_text("等待审批"):
                failures.append("参数闸门拦截后审批单未保持 pending 状态")
            await shot("04_param_tamper_blocked.png")

            # ---- 5. 改正参数 → 批准并执行 → 复检 Before/After 指标对比 ----
            await js("(() => { const ta = document.querySelector('#apr-args');"
                     "ta.value = JSON.stringify({service:'order-service', target_version:'v2.4.0'}, null, 2);"
                     "ta.dispatchEvent(new Event('input'));"
                     "document.querySelector('#btn-approve').click(); })(); true;")
            if not await wait_text("已执行修复并复检", timeout=8):
                failures.append("批准执行后未出现复检恢复提示")
            if not await wait_text("错误率"):
                failures.append("复检结果未展示 Before/After 指标对比")
            await asyncio.sleep(0.4)
            await shot("05_approved_recovered.png")

            # ---- 6. 幂等重放验证 ----
            await js("document.querySelector('#btn-replay').click(); true;")
            if not await wait_text("命中幂等锁", timeout=6):
                failures.append("重复提交未命中幂等锁")
            await shot("06_idempotent_replay.png")

            # ---- 7. 版本漂移 → 409 硬拦截 ----
            await js("(() => { document.querySelector('#scenario-select').value='stale_version_conflict';"
                     "document.querySelector('#scenario-select').dispatchEvent(new Event('change'));"
                     "document.querySelector('#btn-run-scenario').click(); })(); true;")
            await wait_text("高危操作 · 等待审批", timeout=6)
            await asyncio.sleep(0.3)
            await js("document.querySelector('#btn-bump').click(); true;")
            if not await wait_text("将触发版本冲突拦截", timeout=6):
                failures.append("模拟配置漂移未生效")
            await js("document.querySelector('#btn-approve').click(); true;")
            if not await wait_text("版本冲突已拦截", timeout=8):
                failures.append("ETag 漂移后未触发版本冲突拦截")
            await shot("07_version_conflict.png")

            # ---- 8. 审批记录与操作审计视图 + 移动端 390px 零水平溢出校验 ----
            await js("document.querySelector('button[data-view=\"approvals\"]').click(); true;")
            await asyncio.sleep(0.4)
            if not await wait_text("版本冲突拦截"):
                failures.append("审批记录页未展示最新拦截记录")
            await shot("08_approvals_list.png")

            await call("Emulation.setDeviceMetricsOverride", {
                "width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True,
            })
            await js("document.querySelector('button[data-view=\"console\"]').click(); true;")
            await asyncio.sleep(0.4)
            overflow = await js("document.documentElement.scrollWidth > window.innerWidth")
            if overflow:
                failures.append("移动端 390px 视口存在水平溢出")
            await shot("09_mobile_390.png")

            errs = await js("window.__errs || []") or []
            if errs:
                failures.append("前端运行时报错: " + "; ".join(map(str, errs)))

            if sync_docs and not failures:
                docs_dir = ROOT / "docs" / "screens"
                docs_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(home_shot, docs_dir / "console-home-1440.png")
                shutil.copy2(approval_shot, docs_dir / "console-approval-1440.png")
                print("  已同步最新展示截图至 docs/screens/")
    finally:
        chrome.terminate()
        try:
            chrome.wait(timeout=5)
        except Exception:
            chrome.kill()

    print("\n=== UI 冒烟结果 ===")
    if failures:
        for f in failures:
            print("FAIL:", f)
        return 1
    print("全部 8 条 E2E 动线 + 移动端 390px 零溢出校验通过，前端零报错！")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="值守（OpsCopilot）E2E UI 冒烟验证")
    parser.add_argument("--auto-server", action="store_true", help="自动启动独立临时 uvicorn 服务并在结束后关闭")
    parser.add_argument("--port", type=int, default=8028, help="auto-server 监听端口")
    parser.add_argument("--sync-docs", action="store_true", help="通过后同步首屏与审批截图到 docs/screens/")
    args = parser.parse_args()

    server = None
    base_url = DEFAULT_URL
    try:
        if args.auto_server:
            tmp_db = SHOT_DIR / "ui_smoke.db"
            SHOT_DIR.mkdir(parents=True, exist_ok=True)
            if tmp_db.exists():
                tmp_db.unlink()
            env = os.environ.copy()
            env["OPS_DB_PATH"] = str(tmp_db)
            env.pop("OPS_MCP_DEMO", None)
            server = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "api.app:app", "--host", "127.0.0.1", "--port", str(args.port)],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            base_url = f"http://127.0.0.1:{args.port}/"
            for _ in range(40):
                try:
                    urllib.request.urlopen(base_url + "health", timeout=1).read()
                    break
                except Exception:
                    time.sleep(0.25)
        return asyncio.run(run_smoke(base_url, sync_docs=args.sync_docs))
    finally:
        if server is not None:
            server.terminate()
            try:
                server.wait(timeout=4)
            except Exception:
                server.kill()


if __name__ == "__main__":
    sys.exit(main())
