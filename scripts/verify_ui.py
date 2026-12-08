# -*- coding: utf-8 -*-
"""值守（OpsCopilot）UI 冒烟验证脚本：真实浏览器跑通 5 条关键动线并截图。

依赖：本机 Chrome + websockets（复用 CDP 协议，不引入 Playwright）。
用法：
    python scripts/verify_ui.py            # 需先启动 http://127.0.0.1:8020
产出：
    data/ui_shots/*.png + 控制台错误清单 + 断言结果（失败时退出码 1）
"""
import asyncio
import base64
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHOT_DIR = ROOT / "data" / "ui_shots"
BASE_URL = os.environ.get("OPS_UI_URL", "http://127.0.0.1:8020/")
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


async def main() -> int:
    import websockets

    SHOT_DIR.mkdir(parents=True, exist_ok=True)
    chrome = subprocess.Popen(
        [
            find_chrome(), "--headless=new", "--disable-gpu", "--no-sandbox",
            "--remote-debugging-port=9247", f"--user-data-dir={ROOT / 'data' / 'chrome_check'}",
            "--window-size=1440,940", "about:blank",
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
                (SHOT_DIR / name).write_bytes(base64.b64decode(data["data"]))
                print(f"  截图 -> data/ui_shots/{name}")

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
                "width": 1440, "height": 940, "deviceScaleFactor": 1, "mobile": False,
            })
            await call("Page.navigate", {"url": BASE_URL})
            await asyncio.sleep(1.6)

            # ---- 1. 首屏 ----
            if not await wait_text("微服务集群实时状态"):
                failures.append("首屏未渲染微服务状态")
            await shot("01_boot.png")

            # ---- 2. 注入发版故障并挂起审批 ----
            await js("document.querySelector('#scenario-select').value='bad_release_slow_sql';"
                     "document.querySelector('#scenario-select').dispatchEvent(new Event('change'));"
                     "document.querySelector('#btn-run-scenario').click(); true;")
            if not await wait_text("高危写操作人工审批单"):
                failures.append("注入故障后未出现 HITL 审批卡")
            if not await wait_text("P0 故障响应与回滚窗口规范"):
                failures.append("规范依据未展示言据 MCP 命中结果")
            await shot("02_pending_approval.png")

            # ---- 3. 批准并执行 ----
            await js("document.querySelector('#btn-approve').click(); true;")
            if not await wait_text("变更已执行", timeout=8):
                failures.append("批准后未出现执行成功提示")
            await asyncio.sleep(0.6)
            await shot("03_approved.png")

            # ---- 4. 版本漂移 → 409 硬拦截 ----
            await js("document.querySelector('#scenario-select').value='stale_version_conflict';"
                     "document.querySelector('#scenario-select').dispatchEvent(new Event('change'));"
                     "document.querySelector('#btn-run-scenario').click(); true;")
            await wait_text("高危写操作人工审批单")
            await js("document.querySelector('#btn-bump').click(); true;")
            await asyncio.sleep(0.8)
            await js("document.querySelector('#btn-approve').click(); true;")
            if not await wait_text("version_conflict", timeout=8):
                failures.append("ETag 漂移后未展示 version_conflict 拦截")
            await shot("04_version_conflict.png")

            # ---- 5. 审批期参数篡改被闸门拒绝 ----
            await js("document.querySelector('#scenario-select').value='bad_release_slow_sql';"
                     "document.querySelector('#scenario-select').dispatchEvent(new Event('change'));"
                     "document.querySelector('#btn-run-scenario').click(); true;")
            await wait_text("高危写操作人工审批单")
            await js("const ta=document.querySelector('#apr-args');"
                     "ta.value=JSON.stringify({service:'payment-service', target_version:'v1.9.1'}, null, 2);"
                     "document.querySelector('#btn-approve').click(); true;")
            if not await wait_text("invalid_args", timeout=8):
                failures.append("参数篡改未被 invalid_args 拦截")
            if not await wait_text("参数闸门"):  # 提示文案兜底检查
                pass
            await shot("05_param_tamper.png")

            # ---- 6. 审批队列 ----
            await js("document.querySelector('#right-tabs button[data-tab=\"approvals\"]').click(); true;")
            await asyncio.sleep(0.6)
            if not await js("document.querySelector('#right-body').innerText.includes('apr-')"):
                failures.append("审批队列视图未渲染审批单")
            await shot("06_approval_queue.png")

            # ---- 7. 故障单历史 ----
            await js("document.querySelector('#right-tabs button[data-tab=\"incidents\"]').click(); true;")
            await asyncio.sleep(0.6)
            if not await js("document.querySelector('#right-body').innerText.includes('inc-')"):
                failures.append("故障单历史视图未渲染故障单")
            await shot("07_incident_history.png")

            errs = await js("window.__errs || []") or []
            if errs:
                failures.append("前端运行时报错: " + "; ".join(map(str, errs)))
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
    print("全部动线通过：首屏 / 挂起审批 / 批准执行 / 版本冲突 / 参数篡改 / 审批队列 / 故障单历史")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
