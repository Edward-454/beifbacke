import logging
import os
import re
import time
import json
import subprocess
import random
import requests
from datetime import datetime
from playwright.sync_api import sync_playwright
from error_watcher import ErrorWatcher
from typing import Optional

from const import *

from captcha_playwright import solve_captcha_in_browser
from captcha_text_sequence import solve_text_sequence_captcha

_cloak_launch = None
_HAS_CLOAKBROWSER = None

def _get_cloak_launch():
    global _cloak_launch, _HAS_CLOAKBROWSER
    if _HAS_CLOAKBROWSER is None:
        try:
            from cloakbrowser import launch as _cloak_launch
            _HAS_CLOAKBROWSER = True
        except ImportError:
            _HAS_CLOAKBROWSER = False
    return _cloak_launch if _HAS_CLOAKBROWSER else None


class DataFetcher:

    def __init__(self, username: str, password: str):
        if 'PYTHON_IN_DOCKER' not in os.environ:
            import dotenv
            dotenv.load_dotenv(verbose=True)
        self._username = username
        self._password = password

        self.DRIVER_IMPLICITY_WAIT_TIME = int(os.getenv("DRIVER_IMPLICITY_WAIT_TIME", 60))
        self.RETRY_TIMES_LIMIT = int(os.getenv("RETRY_TIMES_LIMIT", 5))
        self.LOGIN_EXPECTED_TIME = int(os.getenv("LOGIN_EXPECTED_TIME", 10))
        self.RETRY_WAIT_TIME_OFFSET_UNIT = int(os.getenv("RETRY_WAIT_TIME_OFFSET_UNIT", 10))
        self.IGNORE_USER_ID = os.getenv("IGNORE_USER_ID", "xxxxx,xxxxx").split(",")

        self._pw = None
        self._browser = None
        self._context = None
        self._page = None
        self._rk001_detected = False

        # ── 余额不足双通道通知初始化（参考 SensorUpdator） ──
        self._init_balance_notify()

    # ──────────────────────────────────────────────
    # 通知渠道：Pushplus + UrlPush Webhook
    # 参考 SensorUpdator._init_balance_notify + Notify.py
    # PUSH_TYPE=None/空 则禁用，否则两种渠道都用
    # ──────────────────────────────────────────────
    def _init_balance_notify(self):
        push_type = os.getenv("PUSH_TYPE", "None").lower().strip()
        if push_type in ("none", "", "null"):
            self.balance_notify = None
            logging.info("余额不足通知已禁用 (PUSH_TYPE=None)")
            return

        # 优先复用 notify.py（如存在），否则用内联实现
        try:
            from notify import PushplusNotify, UrlPushNotify
            pushplus = PushplusNotify()
            urlpush = UrlPushNotify()
            logging.info("已加载 notify.py 双通道通知")

            def _combined_notify(user_id, balance):
                for notifier in (pushplus, urlpush):
                    try:
                        notifier(user_id, balance)
                    except Exception as e:
                        logging.error(f"推送通知失败 {notifier}: {e}")

            self.balance_notify = _combined_notify
        except Exception as e:
            logging.info(f"未找到 notify.py，使用内联双通道通知: {e}")

            def _combined_notify(user_id, balance):
                for fn in (self._notify_pushplus, self._notify_urlpush):
                    try:
                        fn(user_id, balance)
                    except Exception as ex:
                        logging.error(f"推送通知失败 {fn.__name__}: {ex}")

            self.balance_notify = _combined_notify

    def _notify_pushplus(self, user_id: str, balance: float):
        """参考 Notify.PushplusNotify：余额低于阈值才推"""
        BALANCE = float(os.getenv("BALANCE", 10.0))
        logging.info(f"检查电费余额。当余额低于 {BALANCE} 元时，将发送通知(Pushplus)")
        if balance >= BALANCE:
            return False
        raw = os.getenv("PUSHPLUS_TOKEN", "").strip()
        if not raw:
            logging.error("未配置 PUSHPLUS_TOKEN，无法发送 Pushplus 通知")
            return False
        title = "电费余额不足提醒"
        content = f"您用户号的当前电费余额为：{balance}元，请及时充值。"
        ok = False
        for token in [t.strip() for t in raw.split(",") if t.strip()]:
            try:
                url = ("http://www.pushplus.plus/send?token=" + token +
                       "&title=" + title + "&content=" + content)
                resp = requests.get(url, timeout=15)
                logging.info(
                    f"用户当前余额 {balance} 元低于 {BALANCE} 元，"
                    f"Pushplus推送状态[{resp.status_code}]"
                )
                if resp.status_code == 200:
                    ok = True
            except Exception as e:
                logging.error(f"Pushplus 推送失败: {e}")
        return ok

    def _notify_urlpush(self, user_id: str, balance: float):
        """参考 Notify.UrlPushNotify：POST JSON Webhook"""
        BALANCE = float(os.getenv("BALANCE", 10.0))
        logging.info(f"检查电费余额。当余额低于 {BALANCE} 元时，将发送通知(Webhook)")
        if balance >= BALANCE:
            return False
        url = os.getenv("PUSH_URL", "https://wx.hyhgttre.dpdns.org/wxsend")
        token = (
            os.getenv("PUSH_TOKEN", "").strip()
            or os.getenv("WX_TOKEN", "").strip()
            or os.getenv("WX_TOKEN_KEY", "").strip()
        )
        if not token:
            logging.error("未配置 PUSH_TOKEN，无法发送 Webhook 通知")
            return False
        title = "电费余额不足提醒"
        content = f"您用户号的当前电费余额为：{balance}元，请及时充值。"
        headers = {"Authorization": token, "Content-Type": "application/json"}
        body = {"title": title, "content": content}
        try:
            resp = requests.post(url, headers=headers, json=body, timeout=15)
            logging.info(
                f"用户当前余额 {balance} 元低于 {BALANCE} 元，"
                f"Webhook推送状态[{resp.status_code}]: {resp.text[:200]}"
            )
            return resp.status_code == 200
        except Exception as e:
            logging.error(f"Webhook 推送失败: {e}")
            return False

    def _send_notification(self, user_id: str, balance: float):
        """获取到余额后发送通知：参考 SensorUpdator.update_one_userid 的 notify 部分"""
        msg = f"户号当前电费余额为 {balance} 元"
        logging.info(f"[通知] {msg}")
        if getattr(self, "balance_notify", None) is not None:
            try:
                self.balance_notify(user_id, balance)
            except Exception as e:
                logging.error(f"[]余额通知推送异常: {e}")
        else:
            logging.debug(f"[] 通知渠道未启用，跳过推送")
        return True

    def _click_button(self, page, selector: str):
        page.wait_for_selector(selector, state="visible", timeout=self.DRIVER_IMPLICITY_WAIT_TIME * 1000)
        page.click(selector)
        self._random_delay(0.1, 0.5)

    def _setup_browser(self):
        """Launch or connect to browser with full stealth."""
        if getattr(self, '_pw', None) is not None:
            try:
                self._pw.stop()
            except Exception:
                pass
        self._pw = None

        browser_lang = os.getenv("BROWSER_LANGUAGE", "zh-CN,zh,en-US,en")
        browser_ua = os.getenv("BROWSER_USER_AGENT", "")
        device_scale = float(os.getenv("BROWSER_DEVICE_SCALE_FACTOR", "1"))
        ws = os.getenv("BROWSER_WINDOW_SIZE", "1920,1080").split(",")
        vw, vh = int(ws[0]), int(ws[1])
        primary_lang = browser_lang.split(",")[0] if browser_lang else "zh-CN"
        langs = [x.strip() for x in browser_lang.split(",") if x.strip()] or ["zh-CN","zh","en-US","en"]

        cdp_mode = False

        cdp_url = os.getenv("CHROME_CDP_URL", "").strip()
        if cdp_url:
            if cdp_url.startswith("ws://"):
                cdp_url = cdp_url.replace("ws://", "http://", 1)
            elif cdp_url.startswith("wss://"):
                cdp_url = cdp_url.replace("wss://", "https://", 1)
            logging.info(f"CDP 接管模式: 连接真实浏览器 {cdp_url}")
            self._pw = sync_playwright().start()
            try:
                self._browser = self._pw.chromium.connect_over_cdp(cdp_url)
            except Exception as e:
                logging.error(f"CDP 连接失败: {e}")
                try:
                    self._pw.stop()
                except Exception:
                    pass
                raise
            contexts = self._browser.contexts
            if contexts:
                self._context = contexts[0]
                pages = self._context.pages
                self._page = pages[0] if pages else self._context.new_page()
            else:
                self._context = self._browser.new_context()
                self._page = self._context.new_page()
            logging.info("CDP 模式: 保留真实浏览器 Cookie")
            if not browser_ua:
                try:
                    browser_ua = self._page.evaluate("() => navigator.userAgent")
                except Exception:
                    pass
                if not browser_ua:
                    browser_ua = self._get_chrome_user_agent()
            cdp_mode = True
            logging.info(f"CDP 连接成功，真实 UA: {browser_ua[:60]}...")

        cloak_mode = False
        if not cdp_mode:
            headless = False
            if os.environ.get("DISPLAY") is None:
                headless = True
            if os.environ.get("PYTHON_IN_DOCKER") is None and os.getenv("DEBUG_MODE", "false").lower() == "true":
                headless = False
                logging.info("DEBUG_MODE: 显示浏览器窗口，可观察完整操作过程")

            use_cloak = (
                os.environ.get("PYTHON_IN_DOCKER") is None
                and os.getenv("DEBUG_MODE", "false").lower() != "true"
            )
            if use_cloak:
                cloak_fn = _get_cloak_launch()
                if cloak_fn:
                    try:
                        logging.info("使用 CloakBrowser 启动隐身浏览器...")
                        self._browser = cloak_fn(
                            headless=headless,
                            timezone="Asia/Shanghai",
                            locale=primary_lang,
                            humanize=False,
                        )
                        self._context = self._browser.new_context(
                            viewport={"width": vw, "height": vh},
                            locale=primary_lang.replace("-", "_"),
                            timezone_id="Asia/Shanghai",
                            device_scale_factor=device_scale,
                            is_mobile=False,
                            has_touch=False,
                            extra_http_headers={"Accept-Language": browser_lang},
                        )
                        if not browser_ua:
                            _tmp_page = self._browser.new_page()
                            try:
                                browser_ua = _tmp_page.evaluate("() => navigator.userAgent")
                                logging.info("CloakBrowser UA: " + browser_ua[:60] + "...")
                            finally:
                                _tmp_page.close()
                        cloak_mode = True
                        self._pw = None
                        logging.info("CloakBrowser 启动成功")
                    except Exception as e:
                        logging.warning(f"CloakBrowser 启动失败，回退到 Playwright: {e}")
                        try:
                            if hasattr(self, '_browser') and self._browser is not None:
                                self._browser.close()
                        except Exception:
                            pass
                        self._browser = None
                        self._context = None
                        self._pw = sync_playwright().start()

            if not cloak_mode:
                if self._pw is None:
                    self._pw = sync_playwright().start()
                if not browser_ua:
                    browser_ua = self._get_chrome_user_agent()
                    logging.info("Playwright UA: " + browser_ua[:50] + "...")

                args = [
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-blink-features=AutomationControlled",
                    "--disable-infobars",
                    "--disable-extensions",
                    "--disable-default-apps",
                    "--disable-background-networking",
                    "--disable-sync",
                    "--disable-translate",
                    "--metrics-recording-only",
                    "--no-first-run",
                    "--disable-client-side-phishing-detection",
                    "--disable-crash-reporter",
                    "--disable-domain-reliability",
                    "--disable-component-update",
                    f"--window-size={vw},{vh}",
                ]
                if os.environ.get("PYTHON_IN_DOCKER") is not None:
                    args.extend([
                        "--disable-gpu",
                        "--use-gl=swiftshader",
                        "--disable-software-rasterizer",
                        "--disable-features=AudioServiceOutOfProcess,IsolateOrigins,site-per-process",
                        "--lang=zh-CN",
                    ])
                if headless:
                    args.append("--headless=new")

                self._context = self._pw.chromium.launch_persistent_context(
                    user_data_dir="",
                    headless=headless,
                    args=args,
                    viewport={"width": vw, "height": vh},
                    user_agent=browser_ua,
                    locale=primary_lang.replace("-", "_"),
                    timezone_id="Asia/Shanghai",
                    device_scale_factor=device_scale,
                    no_viewport=False,
                )
                self._browser = self._context.browser

        ua_u = browser_ua.upper()
        if "WINDOWS" in ua_u or "WIN64" in ua_u:
            ua_platform = "Win32"
            ua_os = "Windows"
            ua_os_lc = "win"
            ua_platform_version = "10.0"
        else:
            ua_platform = "Linux x86_64"
            ua_os = "Linux"
            ua_os_lc = "linux"
            ua_platform_version = "6.8.0"

        cr = re.search(r"Chrome/(\d+)", browser_ua)
        cm = cr.group(1) if cr else "120"
        L = json.dumps(langs)
        PL = json.dumps(primary_lang)
        UP = json.dumps(ua_platform)
        OL = json.dumps(ua_os_lc)
        OS = json.dumps(ua_os)
        CM = json.dumps(cm)
        VW = json.dumps(vw)
        VH = json.dumps(vh)
        FPV = json.dumps(cm + ".0.0.0")
        FPVV = json.dumps(ua_platform_version)

        if cdp_mode:
            init_js = (
                "(() => {"
                "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
                "delete window.__playwright;"
                "delete window.__pw_manual;"
                "const oq=(navigator.permissions||{}).query;"
                "if(oq)navigator.permissions.query=function(p){"
                "if(p.name==='notifications')return Promise.resolve({state:'prompt',onchange:null});"
                "if(p.name==='geolocation')return Promise.resolve({state:'prompt',onchange:null});"
                "return oq.call(navigator.permissions,p);};"
                "})();"
            )
            logging.info("CDP 模式: 使用精简反检测脚本 (仅隐藏自动化痕迹)")
        elif cloak_mode:
            init_js = (
                "(() => {"
                "delete window.__playwright;"
                "delete window.__pw_manual;"
                "})();"
            )
            logging.info("CloakBrowser 模式: 使用最小化脚本 (仅清理 Playwright 痕迹)")
        else:
            init_js = (
            "(() => {"
            "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
            "const patchWebGL = (proto) => {if(!proto||!proto.getParameter)return;"
            "const orig=proto.getParameter;proto.getParameter=function(p){"
            "if(p===37445)return'Intel Inc.';if(p===37446)return'Intel(R) UHD Graphics 620';"
            "return orig.apply(this,arguments);};};"
            "if(typeof WebGLRenderingContext!=='undefined')"
            "patchWebGL(WebGLRenderingContext.prototype);"
            "if(typeof WebGL2RenderingContext!=='undefined')"
            "patchWebGL(WebGL2RenderingContext.prototype);"
            "Object.defineProperty(navigator,'language',{get:()=>"+PL+"});"
            "Object.defineProperty(navigator,'languages',{get:()=>Object.freeze("+L+")});"
            "Object.defineProperty(navigator,'platform',{get:()=>"+UP+"});"
            "Object.defineProperty(navigator,'hardwareConcurrency',{get:()=>8});"
            "Object.defineProperty(navigator,'deviceMemory',{get:()=>8});"
            "Object.defineProperty(navigator,'maxTouchPoints',{get:()=>0});"
            "Object.defineProperty(navigator,'doNotTrack',{get:()=>null});"
            "Object.defineProperty(navigator,'connection',{get:()=>({"
            "effectiveType:'4g',rtt:50,downlink:10,saveData:false})});"
            "const _pdfMimes=[{type:'application/pdf',suffixes:'pdf'},"
            "{type:'application/x-nacl',suffixes:''}];"
            "const _pdfNames=["
            "{name:'PDF Viewer',filename:'internal-pdf-viewer',description:'Portable Document Format'},"
            "{name:'Chrome PDF Viewer',filename:'internal-pdf-viewer',description:'Portable Document Format'},"
            "{name:'Chromium PDF Viewer',filename:'internal-pdf-viewer',description:'Portable Document Format'},"
            "{name:'Microsoft Edge PDF Viewer',filename:'internal-pdf-viewer',description:'Portable Document Format'},"
            "{name:'WebKit built-in PDF',filename:'internal-pdf-viewer',description:'Portable Document Format'}];"
            "const _plugins=_pdfNames.map((n,i)=>{"
            "const p=Object.create(Plugin.prototype);"
            "Object.defineProperties(p,{name:{value:n.name,enumerable:true},"
            "filename:{value:n.filename,enumerable:true},"
            "description:{value:n.description,enumerable:true},"
            "length:{value:_pdfMimes.length,enumerable:true}});"
            "_pdfMimes.forEach((m,mi)=>{const mt=Object.create(MimeType.prototype);"
            "Object.defineProperties(mt,{type:{value:m.type,enumerable:true},"
            "suffixes:{value:m.suffixes,enumerable:true},"
            "description:{value:m.type,enumerable:true},"
            "enabledPlugin:{value:p,enumerable:true}});p[mi]=mt;});return p;});"
            "Object.defineProperty(navigator,'plugins',{get:()=>{"
            "const list=_plugins.slice();"
            "list.item=function(i){return this[i]||null;};"
            "list.namedItem=function(n){return this.find(p=>p.name===n)||null;};"
            "list.refresh=function(){};return list;}});"
            "Object.defineProperty(navigator,'mimeTypes',{get:()=>_pdfMimes});"
            "const _uaData={brands:["
            "{brand:'Chromium',version:"+CM+"},"
            "{brand:'Google Chrome',version:"+CM+"},"
            "{brand:'Not A;Brand',version:'99'}],"
            "mobile:false,platform:"+OS+"};"
            "const _highEntropy={brands:_uaData.brands,mobile:false,"
            "platform:"+OS+",platformVersion:"+FPVV+","
            "architecture:'x86_64',model:'',uaFullVersion:"+FPV+","
            "fullVersionList:["
            "{brand:'Chromium',version:"+FPV+"},"
            "{brand:'Google Chrome',version:"+FPV+"},"
            "{brand:'Not A;Brand',version:'99.0.0.0'}],"
            "bitness:'64',wow64:false};"
            "const _uaProxy=new Proxy(_uaData,{"
            "get(t,p){if(p==='getHighEntropyValues')return function(){"
            "return Promise.resolve(Object.assign({},_highEntropy));};"
            "if(p==='toJSON')return function(){return{brands:t.brands,mobile:t.mobile,platform:t.platform};};"
            "return t[p];}});"
            "Object.defineProperty(navigator,'userAgentData',{get:()=>_uaProxy});"
            "Object.defineProperty(window,'chrome',{get:()=>({"
            "app:{isInstalled:false,InstallState:{DISABLED:'disabled',INSTALLED:'installed',NOT_INSTALLED:'not_installed'},"
            "RunningState:{CANNOT_RUN:'cannot_run',READY_TO_RUN:'ready_to_run',RUNNING:'running'}},"
            "runtime:{"
            "PlatformOs:"+OL+",PlatformArch:'x86-64',"
            "PlatformNaclArch:'x86-64',"
            "OnInstalledReason:{CHROME_UPDATE:'chrome_update',INSTALL:'install',"
            "SHARED_MODULE_UPDATE:'shared_module_update',UPDATE:'update'},"
            "OnRestartRequiredReason:{APP_UPDATE:'app_update',OS_UPDATE:'os_update',PERIODIC:'periodic'},"
            "RequestUpdateCheckStatus:{NO_UPDATE:'no_update',THROTTLED:'throttled',UPDATE_AVAILABLE:'update_available'},"
            "connect:function(){return{onDisconnect:{addListener:function(){}},onMessage:{addListener:function(){}},postMessage:function(){}};}"
            ",sendMessage:function(cb){if(cb)cb();}"
            "}})});"
            "Object.defineProperty(window,'outerWidth',{get:()=>"+VW+"});"
            "Object.defineProperty(window,'outerHeight',{get:()=>"+VH+"});"
            "Object.defineProperty(window,'innerWidth',{get:()=>"+VW+"});"
            "Object.defineProperty(window,'innerHeight',{get:()=>"+VH+"});"
            "Object.defineProperty(screen,'width',{get:()=>"+VW+"});"
            "Object.defineProperty(screen,'height',{get:()=>"+VH+"});"
            "Object.defineProperty(screen,'availWidth',{get:()=>"+VW+"});"
            "Object.defineProperty(screen,'availHeight',{get:()=>"+VH+"});"
            "Object.defineProperty(screen,'colorDepth',{get:()=>24});"
            "Object.defineProperty(screen,'pixelDepth',{get:()=>24});"
            "Object.defineProperty(screen,'orientation',{get:()=>({type:'landscape-primary',angle:0})});"
            "const oq=(navigator.permissions||{}).query;"
            "if(oq)navigator.permissions.query=function(p){"
            "if(p.name==='notifications')return Promise.resolve({state:'prompt',onchange:null});"
            "if(p.name==='geolocation')return Promise.resolve({state:'prompt',onchange:null});"
            "return oq.call(navigator.permissions,p);};"
            "if(typeof Notification!=='undefined'){"
            "Object.defineProperty(Notification,'permission',{get:()=>'default'});}"
            "})();"
        )
        self._context.add_init_script(init_js)
        mode_name = "CDP" if cdp_mode else ("CloakBrowser" if cloak_mode else "标准")
        logging.info(f"反检测 init_script 已注入 ({mode_name}模式)")

        if not cdp_mode and not cloak_mode:
            try:
                cdp = self._browser.new_browser_cdp_session()
                cdp.send("Network.setUserAgentOverride", {
                    "userAgent": browser_ua,
                    "acceptLanguage": browser_lang,
                    "platform": ua_platform,
                    "userAgentMetadata": {
                        "brands": [
                            {"brand": "Chromium", "version": cm},
                            {"brand": "Google Chrome", "version": cm},
                            {"brand": "Not A;Brand", "version": "99"},
                        ],
                        "fullVersionList": [
                            {"brand": "Chromium", "version": cm + ".0.0.0"},
                            {"brand": "Google Chrome", "version": cm + ".0.0.0"},
                            {"brand": "Not A;Brand", "version": "99.0.0.0"},
                        ],
                        "fullVersion": cm + ".0.0.0",
                        "platform": ua_os,
                        "platformVersion": ua_platform_version,
                        "architecture": "x86_64",
                        "model": "",
                        "mobile": False,
                        "bitness": "64",
                        "wow64": False,
                    },
                })
                logging.info("CDP UserAgentMetadata set (Chrome/" + cm + ", platform=" + ua_os + ")")
            except Exception as e:
                logging.warning(f"CDP UserAgentMetadata failed (non-fatal): {e}")

        if cdp_mode:
            self._page.set_default_timeout(self.DRIVER_IMPLICITY_WAIT_TIME * 1000)
            logging.info("Playwright browser ready (CDP + full stealth)")
        else:
            _pages = self._context.pages
            self._page = _pages[0] if _pages else self._context.new_page()
            self._page.set_default_timeout(self.DRIVER_IMPLICITY_WAIT_TIME * 1000)
            mode_label = "CloakBrowser" if cloak_mode else "standard"
            logging.info(f"Browser ready ({mode_label} + stealth)")
        return (self._browser, self._context, self._page)

    @staticmethod
    def _detect_chrome_major_version():
        import glob as _g
        patterns = [
            os.path.expanduser("~/.cache/ms-playwright/chromium-*/chrome-linux/chrome"),
            os.path.expanduser("~/.cache/ms-playwright/chromium-*/chrome-linux64/chrome"),
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
        ]
        for p in patterns:
            binaries = _g.glob(p) if "*" in p else ([p] if os.path.isfile(p) else [])
            for b in binaries:
                try:
                    o = subprocess.check_output([b, "--version"], stderr=subprocess.STDOUT, text=True, timeout=3)
                    m = re.search(r"(\d+)\.", o)
                    if m:
                        return m.group(1)
                except Exception:
                    continue
        return None

    def _get_chrome_user_agent(self):
        v = self._detect_chrome_major_version()
        in_docker = os.environ.get("PYTHON_IN_DOCKER") is not None
        if in_docker:
            if v:
                return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + v + ".0.0.0 Safari/537.36"
            return self._get_random_user_agent()
        if v:
            return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + v + ".0.0.0 Safari/537.36"
        return self._get_random_user_agent()

    def _get_random_user_agent(self):
        ua = random.randint(128, 136)
        in_docker = os.environ.get("PYTHON_IN_DOCKER") is not None
        if in_docker:
            return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + str(ua) + ".0.0.0 Safari/537.36"
        return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" + str(ua) + ".0.0.0 Safari/537.36"

    def _wait_for_captcha_sdk(self, page, timeout: int = 20):
        logging.info("等待腾讯 captcha SDK 加载...")
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                sdk_ready = page.evaluate("""() => {
                    if (typeof window.TencentCaptcha !== 'undefined') return 'TencentCaptcha';
                    if (typeof window.tc_captcha !== 'undefined') return 'tc_captcha';
                    var scripts = document.querySelectorAll('script[src*="captcha"], script[src*="tencent"]');
                    var loaded = 0;
                    for (var i = 0; i < scripts.length; i++) {
                        if (scripts[i].getAttribute('src')) loaded++;
                    }
                    if (loaded > 0) return 'scripts:' + loaded;
                    var container = document.querySelector('#tCaptchaDyContent, .tencent-captcha-dy__warp');
                    if (container) return 'dom_ready';
                    return '';
                }""")
                if sdk_ready:
                    logging.info(f"腾讯 captcha SDK 已就绪: {sdk_ready}")
                    self._random_delay(1.5, 3.0)
                    return True
            except Exception:
                pass
            time.sleep(1)
        logging.warning(f"腾讯 captcha SDK 等待超时 ({timeout}s)，继续尝试登录")
        return False

    @ErrorWatcher.watch
    def _login(self, page, phone_code=False):
        self._rk001_detected = False

        def _on_response(response):
            try:
                url = response.url
                is_api = any(kw in url for kw in [
                    "/api/login", "/user/login", "/oauth/login",
                    "/login.action", "/doLogin", "/auth/login",
                    "riskControl", "risk_control"
                ])
                if is_api:
                    try:
                        ct = response.headers.get("content-type", "")
                        if "json" in ct:
                            body = response.text()
                            logging.info(f"[网络] 登录API响应: url={url[:100]}, status={response.status}, body={body[:300]}")
                            if "RK001" in body:
                                self._rk001_detected = True
                                logging.error("[RK001拦截] 登录API返回风控码")
                    except Exception:
                        pass
                if "riskControl" in url or "risk_control" in url:
                    self._rk001_detected = True
                    logging.error(f"[RK001拦截] 风控端点响应: {url[:120]}")
            except Exception:
                pass

        page.on("response", _on_response)
        try:
            try:
                page.goto(LOGIN_URL, wait_until="domcontentloaded",
                          timeout=self.DRIVER_IMPLICITY_WAIT_TIME * 3 * 1000)
                time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT * 2)
                page.wait_for_selector('.user', state='visible',
                                       timeout=self.DRIVER_IMPLICITY_WAIT_TIME * 3 * 1000)
                self._wait_for_document_ready(page, timeout=self.DRIVER_IMPLICITY_WAIT_TIME)
            except Exception as e:
                logging.error(f"登录页面加载失败: {LOGIN_URL}")
                logging.error(f"异常信息: {e}")
                page.remove_listener("response", _on_response)
                return False

            logging.info(f"打开登录页面: {LOGIN_URL}。\r")
            self._wait_for_captcha_sdk(page)

            if self._rk001_detected or self._is_rk001_blocked(page):
                logging.error("页面加载阶段即检测到 RK001，中止本轮登录以保护账号。")
                page.remove_listener("response", _on_response)
                return False

            self._random_delay(1.5, 3.0)
            try:
                page.wait_for_selector('.el-loading-mask', state='hidden', timeout=10 * 1000)
            except Exception:
                pass
            element = page.wait_for_selector('.user', state='visible', timeout=self.DRIVER_IMPLICITY_WAIT_TIME * 1000)
            self._random_delay(0.5, 1.5)
            element.click()
            logging.info("已找到 user 元素。\r")

            self._random_delay(1.0, 2.5)
            self._click_button(page, "xpath=" + '//*[@id="login_box"]/div[1]/div[1]/div[2]/span')
            self._random_delay(0.8, 2.0)
            self._click_button(page, "xpath=" + '//*[@id="login_box"]/div[2]/div[1]/form/div[1]/div[3]/div/span[2]')
            logging.info("已点击同意选项。\r")
            self._random_delay(1.0, 2.5)

            if self._rk001_detected or self._is_rk001_blocked(page):
                logging.error("同意选项后检测到 RK001，中止登录。")
                page.remove_listener("response", _on_response)
                return False

            if phone_code:
                self._click_button(page, "xpath=" + '//*[@id="login_box"]/div[1]/div[1]/div[3]/span')
                els = page.query_selector_all('.el-input__inner')
                els[2].fill(self._username)
                logging.info(f"已输入用户名: {self._username}\r")
                self._click_button(page, "xpath=" + '//*[@id="login_box"]/div[2]/div[2]/form/div[1]/div[2]/div[2]/div/a')
                self._random_delay(0.5, 1.5)
                logging.info("已点击发送验证码，等待短信...\r")

                import tkinter as tk
                from tkinter import simpledialog, messagebox
                root = tk.Tk()
                root.withdraw()
                root.attributes('-topmost', True)
                code = None
                while True:
                    code = simpledialog.askstring("短信验证码", "请输入6位手机短信验证码：", parent=root)
                    if code is None:
                        root.destroy()
                        logging.error("未输入验证码，登录取消")
                        page.remove_listener("response", _on_response)
                        return False
                    code = code.strip()
                    if len(code) == 6 and code.isdigit():
                        break
                    messagebox.showwarning("格式错误", f"验证码必须为6位数字，当前输入 {len(code)} 位", parent=root)
                root.destroy()
                els[3].fill(code)
                logging.info(f"已输入验证码: {code}。\r")
                self._random_delay(0.5, 1.5)
                self._click_button(page, "xpath=" + '//*[@id="login_box"]/div[2]/div[2]/form/div[2]/div/button/span')
                time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT * 2)
                logging.info("已点击登录按钮。\r")

                logging.info("弹出文字顺序验证码，使用 DEBUG_MODE 专用方案...")
                captcha_passed = solve_text_sequence_captcha(page, LOGIN_URL, self.RETRY_TIMES_LIMIT)
                if captcha_passed:
                    logging.info("验证码已通过，等待页面跳转...")
                    for _ in range(5):
                        time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)
                        if page.url != LOGIN_URL:
                            logging.info("短信验证码登录成功。\r")
                            page.remove_listener("response", _on_response)
                            return True
                    error = self._get_error_message(page, "//div[@class='errmsg-tip']//span")
                    if error:
                        logging.info(f"验证码通过但登录失败: [{error}]\r")
                    else:
                        logging.error("验证码已通过但仍停留在登录页面。")
                else:
                    logging.error("文字顺序验证码识别失败.")
                page.remove_listener("response", _on_response)
                return False
            elif self._password is not None and len(self._password) > 0:
                els = page.query_selector_all('.el-input__inner')
                self._random_delay(0.5, 1.0)
                els[0].click()
                self._random_delay(0.3, 0.8)
                els[0].fill(self._username)
                logging.info(f"已输入用户名: {self._username}\r")
                self._random_delay(0.5, 1.2)
                els[1].click()
                self._random_delay(0.3, 0.8)
                els[1].fill(self._password)
                logging.info("已输入密码。\r")
                self._random_delay(1.0, 2.5)
                self._click_button(page, '.el-button.el-button--primary')
                self._random_delay(2.0, 4.0)
                logging.info("已点击登录按钮。\r")

                if self._rk001_detected:
                    logging.error("[RK001] 网络拦截器检测到风控，立即中止，不尝试验证码。")
                    page.remove_listener("response", _on_response)
                    return False
                if self._is_rk001_blocked(page):
                    logging.error("[RK001] 页面内容检测到风控码，立即中止。")
                    page.remove_listener("response", _on_response)
                    return False

                if page.url != LOGIN_URL:
                    logging.info("无需验证码登录成功 (已被重定向)。\r")
                    page.remove_listener("response", _on_response)
                    return True

                if self._rk001_detected:
                    logging.error("[RK001] 验证码前网络拦截器检测到风控，跳过验证码。")
                    page.remove_listener("response", _on_response)
                    return False

                captcha_passed = solve_captcha_in_browser(page, max_retries=self.RETRY_TIMES_LIMIT)
                if captcha_passed:
                    logging.info("验证码已通过，等待页面跳转...")
                    # 等待更长时间让登录 API 完成
                    for wait_i in range(5):
                        time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)
                        if page.url != LOGIN_URL:
                            logging.info("通过点击验证码登录成功。\r")
                            page.remove_listener("response", _on_response)
                            # self._save_cookies(page)
                            return True
                        # 每次等待时检查是否有错误提示
                        try:
                            diag = page.evaluate("""() => {
                                var info = {errors: [], visible: []};
                                // 收集所有可见的错误消息
                                var errSels = ['.errmsg-tip', '.error-msg', '.el-message--error',
                                    '.el-message__content', '.el-notification__content',
                                    '[class*="error"]', '[class*="errmsg"]', '.msg-text'];
                                for (var i = 0; i < errSels.length; i++) {
                                    var els = document.querySelectorAll(errSels[i]);
                                    for (var j = 0; j < els.length; j++) {
                                        if (els[j].offsetParent !== null) {
                                            var t = (els[j].textContent || '').trim();
                                            if (t) info.errors.push(errSels[i] + ': ' + t);
                                        }
                                    }
                                }
                                // 检查登录按钮状态
                                var btn = document.querySelector('.el-button.el-button--primary');
                                if (btn) {
                                    info.visible.push('login_btn: text="' + btn.textContent.trim() +
                                        '" disabled=' + btn.disabled +
                                        ' loading=' + btn.classList.contains('is-loading'));
                                }
                                // 检查 loading 遮罩
                                var mask = document.querySelector('.el-loading-mask');
                                if (mask && mask.style.display !== 'none') {
                                    info.visible.push('loading_mask: visible');
                                }
                                return info;
                            }""")
                            if diag.get('errors'):
                                logging.warning(f"页面错误信息: {diag['errors']}")
                            if diag.get('visible'):
                                logging.info(f"页面状态: {diag['visible']}")
                        except Exception as e:
                            logging.debug(f"诊断异常: {e}")

                    # 最终检查
                    if page.url != LOGIN_URL:
                        logging.info("通过点击验证码登录成功（延迟跳转）。\r")
                        page.remove_listener("response", _on_response)
                        # self._save_cookies(page)
                        return True
                    else:
                        error = self._get_error_message(page, "//div[@class='errmsg-tip']//span")
                        if error:
                            logging.info(f"验证码通过但登录失败: [{error}]\r")
                        else:
                            try:
                                page.screenshot(path="/data/debug_after_captcha.png")
                                logging.info("已保存诊断截图到 /data/debug_after_captcha.png")
                            except Exception:
                                pass
                            logging.error("验证码已通过但仍停留在登录页面。")
                else:
                    logging.error("点击验证码识别在所有重试后均失败。")
        finally:
            page.remove_listener("response", _on_response)
        return False

    def _wait_for_document_ready(self, page, timeout: int = 30) -> None:
        page.wait_for_load_state("networkidle", timeout=timeout * 1000)
        time.sleep(1)

    def _get_error_message(self, page, path) -> Optional[str]:
        try:
            el = page.query_selector("xpath=" + path)
            return el.inner_text() if el else None
        except Exception:
            return None

    def _is_rk001_blocked(self, page) -> bool:
        if getattr(self, '_rk001_detected', False):
            return True
        try:
            result = page.evaluate("""() => {
                var errorSelectors = [
                    '.errmsg-tip', '.error-msg', '.err-msg',
                    '.el-message--error', '.el-notification__content',
                    '.tencent-captcha-dy__header-text',
                    '[class*="error"]', '[class*="errmsg"]'
                ];
                for (var i = 0; i < errorSelectors.length; i++) {
                    var els = document.querySelectorAll(errorSelectors[i]);
                    for (var j = 0; j < els.length; j++) {
                        var text = (els[j].textContent || '').trim();
                        if (text && /RK001|risk.?control/i.test(text)) return text;
                    }
                }
                var walker = document.createTreeWalker(
                    document.body, NodeFilter.SHOW_TEXT,
                    {acceptNode: function(n) {
                        var p = n.parentElement;
                        if (!p) return NodeFilter.FILTER_REJECT;
                        var tag = p.tagName;
                        if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT')
                            return NodeFilter.FILTER_REJECT;
                        if (p.offsetParent === null && p.tagName !== 'BODY')
                            return NodeFilter.FILTER_REJECT;
                        return NodeFilter.FILTER_ACCEPT;
                    }}
                );
                var node;
                while (node = walker.nextNode()) {
                    if (/RK001/.test(node.textContent)) return node.textContent.trim();
                }
                return '';
            }""")
            if result:
                logging.error(f"[RK001] 页面可见文本中检测到风控码: {result[:80]}")
                return True
        except Exception as e:
            logging.debug(f"RK001 JS检测异常: {e}")
            try:
                body_text = page.text_content("body") or ""
                if "RK001" in body_text:
                    logging.error("[RK001] 页面 body 文本中包含风控码")
                    return True
            except Exception:
                pass
        return False

    def _random_delay(self, min_seconds=0.5, max_seconds=3.0):
        delay = random.uniform(min_seconds, max_seconds)
        time.sleep(delay)

    def fetch(self):
        """主流程：登录 -> 遍历户号 -> 获取余额 -> 发送通知"""
        try:
            self._browser, self._context, self._page = self._setup_browser()
        except Exception as e:
            logging.error(f"浏览器启动/连接失败: {e}")
            raise
        ErrorWatcher.instance().set_page(self._page)
        self._random_delay(1, 3)

        logging.info("开始登录流程")
        try:
            if os.getenv("DEBUG_MODE", "false").lower() == "true":
                if not self._login(self._page, phone_code=True):
                    raise Exception("login failed")
            else:
                if not self._login(self._page):
                    raise Exception("login failed")
        except Exception as e:
            logging.error(f"Login error: {e}")
            self._browser.close()
            if getattr(self, '_pw', None):
                self._pw.stop()
            raise
        logging.info("Logged in")

        try:
            self._page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass
        time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)

        user_id_list = self._get_user_ids()
        for userid_index, user_id in enumerate(user_id_list):
            try:
                self._random_delay(1, 3)
                self._page.goto(BALANCE_URL)
                time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)
                self._choose_current_userid(userid_index)
                time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)

                current_id = self._get_current_userid()
                if current_id in self.IGNORE_USER_ID:
                    continue
                # 以页面实际户号为准
                real_user_id = current_id if current_id else user_id

                balance = self._get_electric_balance()
                if balance is None:
                    logging.error(f"[{real_user_id}] 获取电费余额失败")
                else:
                    logging.info(f"[{real_user_id}] 电费余额: {balance} 元")
                    self._send_notification(real_user_id, balance)

                time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)
            except Exception as e:
                logging.error(f"[] 处理异常: {e}")
                continue

        self._browser.close()
        if getattr(self, '_pw', None):
            self._pw.stop()

    def _get_current_userid(self) -> str:
        try:
            label = self._page.query_selector("xpath=" + "//*[contains(normalize-space(.), '用电户号')]").inner_text() or ""
            matches = re.findall(r"\b\d{13}\b", label)
            if matches:
                return matches[-1]
        except Exception:
            pass
        try:
            page_source = self._page.content() or ""
            match = re.search(r"用电户号[:：\s]*([0-9]{13})", page_source)
            if match:
                return match.group(1)
        except Exception:
            pass
        try:
            dropdown = self._page.query_selector(".el-dropdown")
            text = dropdown.inner_text() or ""
            matches = re.findall(r"\b\d{13}\b", text)
            if matches:
                return matches[-1]
        except Exception:
            pass
        logging.warning("无法读取当前户号")
        return ""

    def _choose_current_userid(self, userid_index):
        elements = self._page.query_selector_all(".button_confirm")
        if elements:
            try:
                self._click_button(self._page, "xpath=" + "//*[@id='app']/div/div[2]/div/div/div/div[2]/div[2]/div/button")
            except Exception:
                pass
        time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)
        self._click_button(self._page, ".el-select .el-input__suffix")
        try:
            self._page.wait_for_selector(
                "xpath=//div[contains(@class,'el-select-dropdown')]//li",
                state="visible",
                timeout=5000,
            )
        except Exception:
            pass
        options = self._get_visible_user_options()
        if userid_index >= len(options):
            logging.error(f"用户索引 {userid_index} 超出范围, 共 {len(options)} 个选项")
            return
        options[userid_index].click()
        logging.info(f"已切换到用户索引 {userid_index}")

    def _get_visible_user_options(self):
        try:
            self._page.wait_for_selector(
                "xpath="
                "//ul[contains(@class,'el-dropdown-menu')]//li"
                " | //div[contains(@class,'el-select-dropdown')]//li[contains(@class,'el-select-dropdown__item')]",
                state="attached",
                timeout=5000,
            )
        except Exception:
            pass
        all_options = self._page.query_selector_all(
            "xpath="
            "//ul[contains(@class,'el-dropdown-menu')]//li"
            " | //div[contains(@class,'el-select-dropdown')]//li[contains(@class,'el-select-dropdown__item')]"
        )
        result = []
        for option in all_options:
            try:
                if not option.is_visible():
                    continue
                cls = option.get_attribute("class") or ""
                if "is-disabled" in cls or "disabled" in cls:
                    continue
                result.append(option)
            except Exception:
                continue
        if not result:
            logging.warning(f"未找到可见的用户选项 (共扫描到 {len(all_options)} 个元素)")
        return result

    def _get_user_ids(self):
        """获取用户 ID 列表：el-dropdown -> 页面源码正则（已去除用电量页面依赖）"""
        try:
            time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)
            dropdowns = self._page.query_selector_all(".el-dropdown")
            if dropdowns:
                self._click_button(self._page, "xpath=" + "//div[@class='el-dropdown']/span")
                time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)
                try:
                    time.sleep(self.RETRY_WAIT_TIME_OFFSET_UNIT)
                    userid_elements = self._page.query_selector(".el-dropdown-menu.el-popper").query_selector_all("li")
                    userid_list = []
                    for element in userid_elements:
                        matches = re.findall("[0-9]+", element.inner_text())
                        if matches:
                            uid = matches[-1]
                            userid_list.append(uid)
                    if userid_list:
                        logging.info(f"从 el-dropdown 获取到 {len(userid_list)} 个用户: {userid_list}")
                        return userid_list
                except Exception as e:
                    logging.debug(f"el-dropdown 获取失败, 尝试其他方式: {e}")

            page_source = self._page.content() or ""
            all_ids = list(set(re.findall(r'\b(\d{13})\b', page_source)))
            if all_ids:
                logging.info(f"从页面源码正则匹配到 {len(all_ids)} 个用户: {all_ids}")
                return all_ids

            logging.error("所有方式均未能获取用户 ID 列表")
            return []
        except Exception as e:
            logging.error(f"获取用户 ID 列表异常: {e}")
            return []

    def _get_electric_balance(self):
        try:
            try:
                title_text = self._page.query_selector("xpath=" + "//p[contains(@class, 'balance_title') and contains(text(), '应交金额')]").inner_text()
                if "应交金额" in title_text:
                    balance_content = self._page.query_selector("xpath=" + "//p[contains(@class, 'balance_title') and contains(text(), '账户余额')]")
                    balance_text = re.sub(r'[^\d.]', '', balance_content.inner_text())
                    if balance_text:
                        return float(balance_text)
            except Exception:
                pass

            balance_text = self._page.query_selector(".cff8").inner_text()
            balance = balance_text.replace("元", "")
            if "欠费" in balance_text:
                return -float(balance)
            else:
                return float(balance)
        except Exception as e:
            logging.error(f"获取余额失败: {e}")
            return None


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    # 示例：DataFetcher("用户名", "密码").fetch()