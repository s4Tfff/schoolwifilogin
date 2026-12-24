"""校园网自动登录 - 本地常驻图形界面程序（Python 标准库，无需额外依赖）。"""
import json
import os
import queue
import re
import sys
import threading
import time
import tkinter as tk
import urllib.parse
import urllib.request
import webbrowser
import winreg
from datetime import datetime
from tkinter import messagebox, scrolledtext, ttk

import nettools
import portal
import security

APP_DIR = (
    os.path.dirname(os.path.abspath(sys.executable))
    if getattr(sys, "frozen", False)
    else os.path.dirname(os.path.abspath(__file__))
)
CONFIG_PATH = os.path.join(APP_DIR, "config.json")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_NAME = "CampusNetAutoLogin"
APP_VERSION = "1.5.0"
GITHUB_REPO = "s4Tfff/schoolwifilogin"
GITHUB_RELEASES_URL = "https://github.com/%s/releases" % GITHUB_REPO
GITHUB_LATEST_API = "https://api.github.com/repos/%s/releases/latest" % GITHUB_REPO
GITHUB_REPO_API = "https://api.github.com/repos/%s" % GITHUB_REPO

DEFAULTS = {
    "username": "",
    "password_enc": "",
    "accounts": [],
    "active_account": "",
    "mode": "auto",
    "portal_url": "",
    "custom_curl": "",
    "service": "",
    "last_service": "",
    "auto_on_start": True,
    "periodic_enabled": False,
    "interval_min": 10,
    "auto_exit_enabled": True,
    "auto_exit_minutes": 1,
    "autostart": False,
    "last_portal": "",
    "onboarding_done": False,
    "update_check_enabled": True,
}

SERVICE_OPTIONS = [
    ("自动识别（推荐）", ""),
    ("中国移动", "CMCC"),
    ("中国联通", "CUCC"),
    ("中国电信", "CTCC"),
    ("校园网", "PUBLIC"),
]
SERVICE_NAMES = {code: name for name, code in SERVICE_OPTIONS}


def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for k in DEFAULTS:
                if k in data:
                    cfg[k] = data[k]
            if "onboarding_done" not in data:
                # 旧版本配置文件：已有用户不再弹出首次引导
                cfg["onboarding_done"] = True
    except Exception:
        pass
    accounts = []
    raw_accounts = cfg.get("accounts")
    if isinstance(raw_accounts, list):
        for a in raw_accounts:
            if isinstance(a, dict) and a.get("username"):
                accounts.append({
                    "username": str(a.get("username", "")).strip(),
                    "password_enc": str(a.get("password_enc", "")),
                })
    cfg["accounts"] = accounts
    if not accounts and cfg.get("username") and cfg.get("password_enc"):
        accounts.append({
            "username": str(cfg.get("username", "")).strip(),
            "password_enc": str(cfg.get("password_enc", "")),
        })
    if accounts:
        active = str(cfg.get("active_account") or "").strip()
        rec = next((a for a in accounts if a["username"] == active), None)
        if rec is None:
            rec = next((a for a in accounts if a["username"] == cfg.get("username")), accounts[0])
        cfg["active_account"] = rec["username"]
        cfg["username"] = rec["username"]
        cfg["password_enc"] = rec["password_enc"]
    else:
        cfg["active_account"] = ""
        cfg["username"] = ""
        cfg["password_enc"] = ""
    return cfg


def save_config(cfg):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def autostart_command():
    if getattr(sys, "frozen", False):
        return '"%s"' % sys.executable
    exe = sys.executable
    if exe.lower().endswith("python.exe"):
        cand = exe[: -len("python.exe")] + "pythonw.exe"
        if os.path.exists(cand):
            exe = cand
    return '"%s" "%s"' % (exe, os.path.abspath(__file__))


def set_autostart(enable):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        if enable:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, autostart_command())
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass


def _replace_outside_placeholders(text, value, token):
    if not value:
        return text
    parts = re.split(r"(\{(?:username|password|portal_url)(?:_enc)?\})", text)
    out = []
    for part in parts:
        if part.startswith("{") and part.endswith("}"):
            out.append(part)
        else:
            out.append(part.replace(value, token))
    return "".join(out)


class App:
    def __init__(self, root):
        self.root = root
        self.cfg = load_config()
        self.password = security.unprotect(self.cfg.get("password_enc", ""))
        self.ui_q = queue.Queue()
        self.worker_running = False
        self.last_check_ts = 0.0
        self.tray = None
        self._hidden_logged = False
        self._detecting = False
        self._auto_exit_job = None
        self._onboarding_win = None
        self._tools_open = False
        self._tools_panel_width = 0
        self._pre_tools_geometry = None
        self._update_check_running = False
        self._update_latest_url = ""
        self._star_check_running = False
        self._nat_running = False
        self._quality_running = False
        self._about_win = None

        root.title("南通职业大学校园网自动登录")
        scale = 1.0
        try:
            scale = max(1.0, min(3.0, root.winfo_fpixels("1i") / 96.0))
        except Exception:
            pass
        self._scale = scale
        sw = max(1, root.winfo_screenwidth())
        sh = max(1, root.winfo_screenheight())
        want_w, want_h = int(720 * scale), int(840 * scale)
        win_w = min(want_w, max(int(420 * scale), sw - int(60 * scale)), sw)
        win_h = min(want_h, max(int(360 * scale), sh - int(100 * scale)), sh)
        pos_x = max(0, (sw - win_w) // 2)
        pos_y = max(0, (sh - win_h) // 3)
        root.geometry("%dx%d+%d+%d" % (win_w, win_h, pos_x, pos_y))
        self._base_min_width = min(int(560 * scale), win_w)
        self._base_min_height = min(int(460 * scale), win_h)
        root.minsize(self._base_min_width, self._base_min_height)
        style = ttk.Style()
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure(".", font=("Microsoft YaHei UI", 10))
        self._build_ui()
        self._load_into_ui()
        self._start_tray()
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        root.after(120, self._pump)
        root.after(300, self._maybe_show_onboarding)
        root.after(600, self._on_startup)
        root.after(1000, self._tick)
        root.after(6000, self._auto_check_updates)
        root.after(6500, self._check_stars)
        self._append_log("程序已就绪。仅适用于南通职业大学校园网（nap.ntvu.edu.cn）；账号密码仅保存在本机（经 Windows 加密存储）。")

    # ---------- 界面 ----------
    def _build_ui(self):
        main = ttk.Frame(self.root, padding=(10, 10, 10, 8))
        main.pack(fill="both", expand=True)

        self._layout = ttk.Frame(main)
        self._layout.pack(fill="both", expand=True)
        paned = ttk.Panedwindow(self._layout, orient="vertical")
        paned.pack(side="left", fill="both", expand=True)
        self._paned = paned

        # 上半部分：可滚动的设置区（高 DPI / 小屏幕时内容不会被裁掉）
        top_holder = ttk.Frame(paned)
        bg = ttk.Style().lookup("TFrame", "background") or "#f0f0f0"
        try:
            _ui_scale = max(1.0, min(3.0, self.root.winfo_fpixels("1i") / 96.0))
        except Exception:
            _ui_scale = 1.0
        self._settings_canvas = tk.Canvas(
            top_holder, highlightthickness=0, bd=0, bg=bg, height=int(300 * _ui_scale),
        )
        vsb = ttk.Scrollbar(top_holder, orient="vertical", command=self._settings_canvas.yview)
        self._settings_canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self._settings_canvas.pack(side="left", fill="both", expand=True)
        self._settings_inner = ttk.Frame(self._settings_canvas)
        self._canvas_window = self._settings_canvas.create_window(
            (0, 0), window=self._settings_inner, anchor="nw",
        )
        self._wrap_labels = []
        content = self._settings_inner
        content.columnconfigure(0, weight=1)

        def wrap_label(parent, text, **kw):
            lbl = ttk.Label(parent, text=text, wraplength=600, justify="left", **kw)
            self._wrap_labels.append(lbl)
            return lbl

        st = ttk.LabelFrame(content, text="运行状态", padding=8)
        st.pack(fill="x")
        st.columnconfigure(0, weight=1)
        self.status_label = tk.Label(
            st, text="● 未检测", font=("Microsoft YaHei UI", 12, "bold"), fg="#666666",
        )
        self.status_label.grid(row=0, column=0, sticky="w")
        self.last_var = tk.StringVar(value="上次登录：—")
        ttk.Label(st, textvariable=self.last_var).grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.tools_toggle_btn = ttk.Button(
            st, text="工具面板 ▸", command=self._toggle_tools,
        )
        self.tools_toggle_btn.grid(row=0, column=1, rowspan=2, sticky="e")
        btns = ttk.Frame(st)
        btns.grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))
        self.detect_btn = ttk.Button(btns, text="检测网络", command=self._detect_network)
        self.detect_btn.pack(side="left", padx=(0, 8))
        self.login_btn = ttk.Button(btns, text="立即登录", command=self._start_login)
        self.login_btn.pack(side="left")
        self.logout_btn = ttk.Button(btns, text="退出登录", command=self._logout_clicked)
        self.logout_btn.pack(side="left", padx=(8, 0))
        self.guide_btn = ttk.Button(btns, text="重新进入引导", command=self._open_onboarding)
        self.guide_btn.pack(side="left", padx=(8, 0))

        acc = ttk.LabelFrame(content, text="账号设置（密码本）", padding=8)
        acc.pack(fill="x", pady=(6, 0))
        acc.columnconfigure(1, weight=1)

        ttk.Label(acc, text="账号本：").grid(row=0, column=0, sticky="w")
        self.account_var = tk.StringVar()
        self.account_combo = ttk.Combobox(
            acc, textvariable=self.account_var, state="readonly", width=20,
        )
        self.account_combo.grid(row=0, column=1, sticky="ew")
        self.account_combo.bind("<<ComboboxSelected>>", self._on_account_select)
        book_btns = ttk.Frame(acc)
        book_btns.grid(row=0, column=2, sticky="w", padx=(8, 0))
        ttk.Button(book_btns, text="保存账号", command=self._on_save_account).pack(side="left")
        ttk.Button(book_btns, text="删除账号", command=self._on_delete_account).pack(side="left", padx=(6, 0))

        ttk.Label(acc, text="账号：").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.user_var = tk.StringVar()
        ttk.Entry(acc, textvariable=self.user_var).grid(row=1, column=1, columnspan=2, sticky="ew", pady=(8, 0))
        ttk.Label(acc, text="密码：").grid(row=2, column=0, sticky="w", pady=(6, 0))
        self.pwd_var = tk.StringVar()
        self.pwd_entry = ttk.Entry(acc, textvariable=self.pwd_var, show="●")
        self.pwd_entry.grid(row=2, column=1, sticky="ew", pady=(6, 0))
        self.show_pwd_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            acc, text="显示密码", variable=self.show_pwd_var, command=self._toggle_show_pwd,
        ).grid(row=2, column=2, sticky="w", padx=(8, 0), pady=(6, 0))

        ttk.Label(acc, text="登录方式：").grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.service_var = tk.StringVar(value="")
        sf = ttk.Frame(acc)
        sf.grid(row=3, column=1, columnspan=2, sticky="w", pady=(8, 0))
        self.service_buttons = {}
        for name, code in SERVICE_OPTIONS:
            rb = tk.Radiobutton(
                sf, text=name, value=code, variable=self.service_var, indicatoron=False,
                font=("Microsoft YaHei UI", 10), padx=8, pady=4, bd=1, relief="raised",
                offrelief="raised", selectcolor="#cfe3ff", cursor="hand2",
            )
            rb.pack(side="left", padx=(0, 5))
            self.service_buttons[code] = rb
        wrap_label(
            acc,
            "仅适用于南通职业大学校园网（nap.ntvu.edu.cn），其他学校未测试。"
            "登录方式一般保持“自动识别”即可；自动识别失败时可点选对应运营商。",
            foreground="#777777",
        ).grid(row=4, column=0, columnspan=3, sticky="ew", pady=(6, 0))

        wrap_label(
            content,
            "小提示：填好账号密码后点“保存账号”可存入密码本；下次在“账号本”下拉框里切换即可登录。",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(4, 0))

        adv = ttk.LabelFrame(content, text="高级设置（一般无需修改）", padding=8)
        adv.pack(fill="x", pady=(6, 0))
        self.adv_open_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            adv, text="展开高级设置（门户地址 / 自定义 cURL 请求）",
            variable=self.adv_open_var, command=self._toggle_adv,
        ).pack(anchor="w")
        self.adv_body = ttk.Frame(adv)
        self.adv_body.columnconfigure(1, weight=1)

        ttk.Label(self.adv_body, text="登录模式：").grid(row=0, column=0, sticky="w", pady=(8, 0))
        self.mode_var = tk.StringVar(value="auto")
        mf = ttk.Frame(self.adv_body)
        mf.grid(row=0, column=1, sticky="w", pady=(8, 0))
        ttk.Radiobutton(
            mf, text="自动识别门户（默认）", value="auto", variable=self.mode_var,
            command=self._toggle_custom,
        ).pack(side="left")
        ttk.Radiobutton(
            mf, text="自定义请求（cURL）", value="custom", variable=self.mode_var,
            command=self._toggle_custom,
        ).pack(side="left", padx=(16, 0))

        self.mode_container = ttk.Frame(self.adv_body)
        self.mode_container.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))

        self.auto_frame = ttk.Frame(self.mode_container)
        self.auto_frame.columnconfigure(1, weight=1)
        ttk.Label(self.auto_frame, text="门户地址（可选）：").grid(row=0, column=0, sticky="w")
        self.portal_var = tk.StringVar()
        ttk.Entry(self.auto_frame, textvariable=self.portal_var).grid(row=0, column=1, sticky="ew")
        wrap_label(
            self.auto_frame,
            "留空即自动探测；若自动探测失败，可把浏览器地址栏看到的认证页网址粘贴到这里。",
            foreground="#777777",
        ).grid(row=1, column=0, columnspan=2, sticky="ew", pady=(4, 0))

        self.custom_frame = ttk.Frame(self.mode_container)
        hint = (
            "使用方法：先在浏览器里手动登录校园网一次 → 按 F12 打开开发者工具 → “网络(Network)” → "
            "勾选“保留日志” → 等掉线后重新登录 → 找到提交账号密码的那条请求 → 右键 → 复制 → "
            "“复制为 cURL (bash)” → 粘贴到下面。\n"
            "请把请求中的真实账号、密码分别替换为 {username} 和 {password}（也可点下方按钮自动替换）。"
        )
        wrap_label(self.custom_frame, hint, foreground="#555555").pack(anchor="w", fill="x")
        txt_wrap = ttk.Frame(self.custom_frame)
        txt_wrap.pack(fill="x", pady=(6, 0))
        self.curl_text = tk.Text(txt_wrap, height=6, wrap="char", font=("Consolas", 9))
        sb = ttk.Scrollbar(txt_wrap, orient="vertical", command=self.curl_text.yview)
        self.curl_text.configure(yscrollcommand=sb.set)
        self.curl_text.pack(side="left", fill="x", expand=True)
        sb.pack(side="right", fill="y")
        ttk.Button(
            self.custom_frame, text="把账号密码自动替换为占位符", command=self._to_placeholders,
        ).pack(anchor="w", pady=(6, 0))

        trig = ttk.LabelFrame(content, text="触发方式", padding=8)
        trig.pack(fill="x", pady=(6, 0))
        self.auto_start_var = tk.BooleanVar()
        ttk.Checkbutton(
            trig, text="程序启动时自动检测并登录", variable=self.auto_start_var,
        ).pack(anchor="w")
        exit_row = ttk.Frame(trig)
        exit_row.pack(anchor="w", fill="x", pady=(6, 0))
        self.auto_exit_var = tk.BooleanVar(value=True)
        self.auto_exit_btn = tk.Checkbutton(
            exit_row, text="登录后自动退出：已开启", variable=self.auto_exit_var,
            indicatoron=False, command=self._on_auto_exit_toggle,
            font=("Microsoft YaHei UI", 10), padx=8, pady=3, bd=1,
            relief="raised", offrelief="raised", selectcolor="#cfe3ff", cursor="hand2",
        )
        self.auto_exit_btn.pack(side="left")
        ttk.Label(exit_row, text="登录成功后").pack(side="left", padx=(8, 0))
        self.auto_exit_min_var = tk.StringVar(value="1")
        ttk.Spinbox(
            exit_row, from_=1, to=1440, width=5, textvariable=self.auto_exit_min_var,
        ).pack(side="left", padx=4)
        ttk.Label(exit_row, text="分钟后自动退出程序").pack(side="left")
        row = ttk.Frame(trig)
        row.pack(anchor="w", fill="x", pady=(4, 0))
        self.periodic_var = tk.BooleanVar()
        self.interval_var = tk.StringVar(value="10")
        ttk.Checkbutton(row, text="每隔", variable=self.periodic_var).pack(side="left")
        ttk.Spinbox(row, from_=1, to=1440, width=5, textvariable=self.interval_var).pack(side="left", padx=4)
        ttk.Label(row, text="分钟检测一次，掉线时自动重新登录").pack(side="left")
        self.autostart_var = tk.BooleanVar()
        ttk.Checkbutton(
            trig, text="开机自动启动本程序（当前用户，随 Windows 登录启动）",
            variable=self.autostart_var,
        ).pack(anchor="w", pady=(4, 0))
        save_row = ttk.Frame(trig)
        save_row.pack(fill="x", pady=(8, 0))
        ttk.Button(save_row, text="保存设置", command=self._save).pack(side="left")
        ttk.Label(save_row, text="修改后请点击保存", foreground="#777777").pack(side="left", padx=(8, 0))
        ttk.Button(save_row, text="退出程序", command=self._quit).pack(side="right")

        wrap_label(
            content,
            "关闭窗口会最小化到右下角系统托盘继续运行；右键托盘图标可“立即登录”“退出登录”或“退出程序”。",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(4, 0))

        # 下半部分：运行日志
        lf = ttk.LabelFrame(paned, text="运行日志", padding=(8, 4))
        self.log_text = scrolledtext.ScrolledText(
            lf, height=4, state="disabled", wrap="word", font=("Consolas", 9),
        )
        self.log_text.pack(fill="both", expand=True)

        paned.add(top_holder, weight=10)
        paned.add(lf, weight=1)

        self._settings_inner.bind("<Configure>", self._on_settings_inner_configure)
        self._settings_canvas.bind("<Configure>", self._on_settings_canvas_configure)
        self.root.bind_all("<MouseWheel>", self._on_settings_mousewheel)
        self._build_tools_panel()

    def _on_settings_inner_configure(self, event=None):
        try:
            self._settings_canvas.configure(scrollregion=self._settings_canvas.bbox("all"))
        except Exception:
            pass

    def _on_settings_canvas_configure(self, event):
        try:
            self._settings_canvas.itemconfigure(self._canvas_window, width=event.width)
            wrap_w = max(160, event.width - 28)
            for lbl in self._wrap_labels:
                try:
                    lbl.configure(wraplength=wrap_w)
                except Exception:
                    pass
        except Exception:
            pass

    def _on_settings_mousewheel(self, event):
        try:
            widget = event.widget
            if isinstance(widget, (tk.Text, ttk.Combobox, ttk.Spinbox)):
                return
            if self._tools_open and hasattr(self, "_tools_canvas"):
                tx = self._tools_canvas.winfo_rootx()
                ty = self._tools_canvas.winfo_rooty()
                if (tx <= event.x_root <= tx + self._tools_canvas.winfo_width()
                        and ty <= event.y_root <= ty + self._tools_canvas.winfo_height()):
                    if self._tools_inner.winfo_reqheight() > self._tools_canvas.winfo_height():
                        step = int(-event.delta / 120)
                        if step:
                            self._tools_canvas.yview_scroll(step, "units")
                    return
            cx = self._settings_canvas.winfo_rootx()
            cy = self._settings_canvas.winfo_rooty()
            if not (cx <= event.x_root <= cx + self._settings_canvas.winfo_width()
                    and cy <= event.y_root <= cy + self._settings_canvas.winfo_height()):
                return
            if self._settings_inner.winfo_reqheight() <= self._settings_canvas.winfo_height():
                return
            step = int(-event.delta / 120)
            if step:
                self._settings_canvas.yview_scroll(step, "units")
        except Exception:
            pass

    def _load_into_ui(self):
        cfg = self.cfg
        self.service_var.set((cfg.get("service") or "").strip())
        self.mode_var.set(cfg.get("mode", "auto") or "auto")
        self.portal_var.set(cfg.get("portal_url", ""))
        self.curl_text.insert("1.0", cfg.get("custom_curl", ""))
        self.auto_start_var.set(bool(cfg.get("auto_on_start", True)))
        self.auto_exit_var.set(bool(cfg.get("auto_exit_enabled", True)))
        try:
            _mins = int(cfg.get("auto_exit_minutes", 1))
        except Exception:
            _mins = 1
        self.auto_exit_min_var.set(str(min(1440, max(1, _mins))))
        self._update_auto_exit_btn_text()
        self.periodic_var.set(bool(cfg.get("periodic_enabled", False)))
        self.interval_var.set(str(cfg.get("interval_min", 10)))
        self.autostart_var.set(bool(cfg.get("autostart", False)))
        self.update_check_var.set(bool(cfg.get("update_check_enabled", True)))
        self.user_var.set(cfg.get("username", ""))
        self.password = security.unprotect(cfg.get("password_enc", ""))
        self.pwd_var.set(self.password)
        self._refresh_account_list(select=cfg.get("active_account", ""))
        self.adv_open_var.set(self.mode_var.get() == "custom")
        self._toggle_adv()

    def _toggle_show_pwd(self):
        self.pwd_entry.configure(show="" if self.show_pwd_var.get() else "●")

    def _toggle_adv(self):
        if self.adv_open_var.get():
            self.adv_body.pack(fill="x")
            self._toggle_custom()
        else:
            self.adv_body.pack_forget()

    def _toggle_custom(self):
        self.auto_frame.pack_forget()
        self.custom_frame.pack_forget()
        if self.mode_var.get() == "custom":
            self.custom_frame.pack(fill="x")
        else:
            self.auto_frame.pack(fill="x")

    # ---------- 使用引导 ----------
    def _maybe_show_onboarding(self):
        if not self.cfg.get("onboarding_done", False):
            self._open_onboarding()

    def _open_onboarding(self):
        if self._onboarding_win is not None:
            try:
                if self._onboarding_win.winfo_exists():
                    self._onboarding_win.deiconify()
                    self._onboarding_win.lift()
                    self._onboarding_win.focus_force()
                    return
            except Exception:
                pass
            self._onboarding_win = None

        scale = max(1.0, min(3.0, getattr(self, "_scale", 1.0)))
        sw = max(1, self.root.winfo_screenwidth())
        sh = max(1, self.root.winfo_screenheight())
        want_w, want_h = int(640 * scale), int(560 * scale)
        win_w = min(want_w, max(int(360 * scale), sw - int(60 * scale)), sw)
        win_h = min(want_h, max(int(320 * scale), sh - int(100 * scale)), sh)
        pos_x = max(0, (sw - win_w) // 2)
        pos_y = max(0, (sh - win_h) // 3)

        win = tk.Toplevel(self.root)
        self._onboarding_win = win
        win.title("使用引导 - 南通职业大学校园网自动登录")
        win.geometry("%dx%d+%d+%d" % (win_w, win_h, pos_x, pos_y))
        win.resizable(False, False)
        win.transient(self.root)
        win.protocol("WM_DELETE_WINDOW", self._skip_onboarding)
        self._ob_step = 0
        self._ob_wrap_labels = []
        self._ob_wrap_w = max(240, win_w - 48)

        self.ob_user_var = tk.StringVar(value=self.user_var.get().strip())
        self.ob_pwd_var = tk.StringVar(value=self.pwd_var.get())
        self.ob_show_pwd_var = tk.BooleanVar(value=False)
        current_service = (self.service_var.get() or "").strip()
        self.ob_service_var = tk.StringVar(
            value=next(
                (name for name, code in SERVICE_OPTIONS if code == current_service),
                SERVICE_OPTIONS[0][0],
            )
        )
        self.ob_auto_exit_var = tk.BooleanVar(value=bool(self.auto_exit_var.get()))
        self.ob_minutes_var = tk.StringVar(value=str(self._get_auto_exit_minutes()))
        self.ob_login_now_var = tk.BooleanVar(value=True)

        def ob_label(parent, text, **kw):
            lbl = ttk.Label(parent, text=text, wraplength=self._ob_wrap_w, justify="left", **kw)
            self._ob_wrap_labels.append(lbl)
            return lbl

        outer = ttk.Frame(win, padding=(18, 16, 18, 12))
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(0, weight=1)

        self._ob_pages_holder = ttk.Frame(outer)
        self._ob_pages_holder.grid(row=0, column=0, sticky="nsew")
        footer = ttk.Frame(outer)
        footer.grid(row=1, column=0, sticky="ew", pady=(8, 0))

        p0 = ttk.Frame(self._ob_pages_holder)
        tk.Label(
            p0, text="欢迎使用校园网自动登录",
            font=("Microsoft YaHei UI", 14, "bold"), anchor="w",
        ).pack(anchor="w")
        ob_label(
            p0,
            "本程序会在启动后自动检测网络：已在线则跳过；未登录时自动用你的学号和密码完成南通职业大学校园网认证。",
            foreground="#333333",
        ).pack(anchor="w", fill="x", pady=(10, 0))
        ob_label(
            p0,
            "接下来只需两步：\n  1. 填写学号与密码（加密保存在本机）\n  2. 设置登录成功后是否自动退出程序",
            foreground="#333333",
        ).pack(anchor="w", fill="x", pady=(10, 0))
        ob_label(
            p0,
            "说明：\n· 仅适用于南通职业大学校园网（nap.ntvu.edu.cn），其他学校未测试\n"
            "· 账号密码使用 Windows 加密后保存在本机 config.json，不会上传到任何服务器\n"
            "· 登录方式默认“自动识别”，一般无需修改\n"
            "· 可随时点击左下角“跳过引导”，之后也能在主界面点“重新进入引导”",
            foreground="#666666",
        ).pack(anchor="w", fill="x", pady=(10, 0))

        p1 = ttk.Frame(self._ob_pages_holder)
        tk.Label(
            p1, text="第 1 步 / 共 2 步：填写账号密码",
            font=("Microsoft YaHei UI", 14, "bold"), anchor="w",
        ).pack(anchor="w")
        ob_label(
            p1,
            "请输入学号和校园网密码，完成后会使用 Windows 加密保存在本机。",
            foreground="#333333",
        ).pack(anchor="w", fill="x", pady=(10, 0))
        form = ttk.Frame(p1)
        form.pack(fill="x", pady=(12, 0))
        form.columnconfigure(1, weight=1)
        ttk.Label(form, text="学号：").grid(row=0, column=0, sticky="w")
        self.ob_user_entry = ttk.Entry(form, textvariable=self.ob_user_var)
        self.ob_user_entry.grid(row=0, column=1, columnspan=2, sticky="ew")
        ttk.Label(form, text="密码：").grid(row=1, column=0, sticky="w", pady=(10, 0))
        self.ob_pwd_entry = ttk.Entry(form, textvariable=self.ob_pwd_var, show="●")
        self.ob_pwd_entry.grid(row=1, column=1, sticky="ew", pady=(10, 0))
        ttk.Checkbutton(
            form, text="显示密码", variable=self.ob_show_pwd_var, command=self._ob_toggle_show_pwd,
        ).grid(row=1, column=2, sticky="w", padx=(8, 0), pady=(10, 0))
        ttk.Label(form, text="登录方式：").grid(row=2, column=0, sticky="w", pady=(10, 0))
        ttk.Combobox(
            form, textvariable=self.ob_service_var, state="readonly",
            values=[name for name, _code in SERVICE_OPTIONS],
        ).grid(row=2, column=1, columnspan=2, sticky="ew", pady=(10, 0))
        ob_label(
            p1,
            "登录方式一般保持“自动识别（推荐）”即可；自动识别失败时再改选对应运营商。\n"
            "如果暂时不想填写，可以点击左下角“跳过引导”。",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(10, 0))

        p2 = ttk.Frame(self._ob_pages_holder)
        tk.Label(
            p2, text="第 2 步 / 共 2 步：登录后自动退出",
            font=("Microsoft YaHei UI", 14, "bold"), anchor="w",
        ).pack(anchor="w")
        ob_label(
            p2,
            "登录成功后，程序可以在一段时间后自动退出（包括右下角托盘图标），避免一直常驻后台。",
            foreground="#333333",
        ).pack(anchor="w", fill="x", pady=(10, 0))
        exit_box = ttk.Frame(p2)
        exit_box.pack(fill="x", pady=(10, 0))
        ttk.Radiobutton(
            exit_box, text="开启：登录成功后自动退出程序",
            variable=self.ob_auto_exit_var, value=True,
            command=self._ob_update_auto_exit_state,
        ).pack(anchor="w")
        row = ttk.Frame(exit_box)
        row.pack(anchor="w", fill="x", pady=(6, 0))
        ttk.Label(row, text="      登录成功后").pack(side="left")
        self.ob_minutes_spin = ttk.Spinbox(
            row, from_=1, to=1440, width=5, textvariable=self.ob_minutes_var,
        )
        self.ob_minutes_spin.pack(side="left", padx=4)
        ttk.Label(row, text="分钟后自动退出（1~1440 分钟）").pack(side="left")
        ttk.Radiobutton(
            exit_box, text="关闭：不自动退出，程序继续常驻系统托盘",
            variable=self.ob_auto_exit_var, value=False,
            command=self._ob_update_auto_exit_state,
        ).pack(anchor="w", pady=(8, 0))
        ob_label(
            p2,
            "提示：完成引导后，仍可在主界面“触发方式”区域随时修改这项设置。",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(10, 0))
        ttk.Separator(p2, orient="horizontal").pack(fill="x", pady=(12, 0))
        ttk.Checkbutton(
            p2, text="点击“完成”后立即尝试登录校园网",
            variable=self.ob_login_now_var,
        ).pack(anchor="w", pady=(10, 0))

        ttk.Button(footer, text="跳过引导", command=self._skip_onboarding).pack(side="left")
        self._ob_next_btn = ttk.Button(footer, text="下一步 →", command=self._onboarding_next)
        self._ob_next_btn.pack(side="right")
        self._ob_back_btn = ttk.Button(footer, text="← 上一步", command=self._onboarding_back)
        self._ob_back_btn.pack(side="right", padx=(0, 6))

        self._ob_pages = [p0, p1, p2]
        self._show_onboarding_step(0)
        win.bind("<Escape>", lambda _e: self._skip_onboarding())
        win.bind("<Return>", lambda _e: self._onboarding_next())
        try:
            win.update_idletasks()
            win.deiconify()
            win.lift()
            win.grab_set()
        except Exception:
            pass

    def _show_onboarding_step(self, step):
        for page in self._ob_pages:
            page.pack_forget()
        last = len(self._ob_pages) - 1
        self._ob_step = max(0, min(last, step))
        self._ob_pages[self._ob_step].pack(fill="both", expand=True)
        self._ob_back_btn.configure(state="disabled" if self._ob_step == 0 else "normal")
        self._ob_next_btn.configure(text="完成" if self._ob_step == last else "下一步 →")
        self._ob_update_auto_exit_state()
        if self._ob_step == 1:
            try:
                self.ob_user_entry.focus_set()
            except Exception:
                pass

    def _ob_toggle_show_pwd(self):
        self.ob_pwd_entry.configure(show="" if self.ob_show_pwd_var.get() else "●")

    def _ob_update_auto_exit_state(self):
        try:
            state = "normal" if self.ob_auto_exit_var.get() else "disabled"
            self.ob_minutes_spin.configure(state=state)
        except Exception:
            pass

    def _onboarding_next(self):
        if self._onboarding_win is None:
            return
        step = self._ob_step
        if step == 1:
            user = self.ob_user_var.get().strip()
            pwd = self.ob_pwd_var.get()
            if not user or not pwd:
                messagebox.showwarning(
                    "提示", "请填写学号和密码；如果暂时不想配置，可以点击“跳过引导”。",
                    parent=self._onboarding_win,
                )
                return
            self.ob_user_var.set(user)
        if step >= len(self._ob_pages) - 1:
            self._finish_onboarding()
            return
        self._show_onboarding_step(step + 1)

    def _onboarding_back(self):
        if self._onboarding_win is None:
            return
        if self._ob_step > 0:
            self._show_onboarding_step(self._ob_step - 1)

    def _close_onboarding(self):
        win = self._onboarding_win
        self._onboarding_win = None
        if win is not None:
            try:
                win.grab_release()
            except Exception:
                pass
            try:
                win.destroy()
            except Exception:
                pass

    def _skip_onboarding(self):
        if self._onboarding_win is None:
            return
        first_run = not bool(self.cfg.get("onboarding_done", False))
        self.cfg["onboarding_done"] = True
        save_config(self.cfg)
        self._close_onboarding()
        if first_run:
            self._append_log("已跳过首次使用引导，之后可随时点击“重新进入引导”再次打开。")
        else:
            self._append_log("已跳过使用引导，未修改任何设置。")

    def _finish_onboarding(self):
        user = self.ob_user_var.get().strip()
        pwd = self.ob_pwd_var.get()
        if not user or not pwd:
            messagebox.showwarning(
                "提示", "请填写学号和密码；如果暂时不想配置，可以点击“跳过引导”。",
                parent=self._onboarding_win,
            )
            self._show_onboarding_step(1)
            return
        enc = security.protect(pwd)
        if not enc:
            messagebox.showerror("错误", "密码加密保存失败，无法保存账号。", parent=self._onboarding_win)
            return
        try:
            minutes = int(str(self.ob_minutes_var.get()).strip())
        except Exception:
            minutes = 1
        minutes = min(1440, max(1, minutes))
        self.ob_minutes_var.set(str(minutes))
        auto_exit = bool(self.ob_auto_exit_var.get())
        service_name = (self.ob_service_var.get() or "").strip()
        service_code = next((code for name, code in SERVICE_OPTIONS if name == service_name), "")

        cfg = self.cfg
        accounts = [dict(a) for a in self._accounts()]
        rec = next((a for a in accounts if a.get("username") == user), None)
        if rec is None:
            accounts.append({"username": user, "password_enc": enc})
        else:
            rec["password_enc"] = enc
        cfg["accounts"] = accounts
        cfg["active_account"] = user
        cfg["username"] = user
        cfg["password_enc"] = enc
        cfg["service"] = service_code
        cfg["auto_exit_enabled"] = auto_exit
        cfg["auto_exit_minutes"] = minutes
        cfg["onboarding_done"] = True
        save_config(cfg)

        self.user_var.set(user)
        self.pwd_var.set(pwd)
        self.password = pwd
        self.service_var.set(service_code)
        self.auto_exit_var.set(auto_exit)
        self.auto_exit_min_var.set(str(minutes))
        self._update_auto_exit_btn_text()
        self._refresh_account_list(select=user)
        login_now = bool(self.ob_login_now_var.get())
        self._close_onboarding()
        self._append_log(
            "引导完成：账号 %s 已加密保存；登录后自动退出：%s"
            % (user, ("已开启（%d 分钟）" % minutes) if auto_exit else "已关闭")
        )
        if not auto_exit:
            if self._cancel_auto_exit():
                self._append_log("已取消原定的自动退出计划")
        elif self._auto_exit_job is not None:
            self._schedule_auto_exit()
        if login_now:
            self._start_login(interactive=False)

    # ---------- 工具面板 ----------
    def _build_tools_panel(self):
        scale = self._scale
        panel_w = int(318 * scale)
        self._tools_panel_width = panel_w
        holder = ttk.Frame(self._layout, width=panel_w)
        holder.pack_propagate(False)
        self._tools_panel = holder

        lf = ttk.LabelFrame(holder, text="工具面板", padding=(8, 6))
        lf.pack(fill="both", expand=True)
        bg = ttk.Style().lookup("TFrame", "background") or "#f0f0f0"
        self._tools_canvas = tk.Canvas(
            lf, highlightthickness=0, bd=0, bg=bg, width=max(180, panel_w - 28),
        )
        vsb = ttk.Scrollbar(lf, orient="vertical", command=self._tools_canvas.yview)
        self._tools_canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self._tools_canvas.pack(side="left", fill="both", expand=True)

        self._tools_inner = ttk.Frame(self._tools_canvas)
        self._tools_canvas_window = self._tools_canvas.create_window(
            (0, 0), window=self._tools_inner, anchor="nw", width=max(180, panel_w - 28),
        )
        self._tools_wrap_labels = []
        wrap_w = max(160, panel_w - 52)

        def tools_wrap(parent, text, **kw):
            lbl = ttk.Label(parent, text=text, wraplength=wrap_w, justify="left", **kw)
            self._tools_wrap_labels.append(lbl)
            return lbl

        def tools_var_label(parent, var):
            lbl = ttk.Label(parent, textvariable=var, wraplength=wrap_w, justify="left")
            self._tools_wrap_labels.append(lbl)
            return lbl

        con = ttk.LabelFrame(self._tools_inner, text="命令行控制台", padding=6)
        con.pack(fill="x")
        self.console_text = scrolledtext.ScrolledText(
            con, width=1, height=7, state="disabled", wrap="word", font=("Consolas", 9),
        )
        self.console_text.pack(fill="x", expand=True)
        crow = ttk.Frame(con)
        crow.pack(fill="x", pady=(6, 0))
        self.console_input_var = tk.StringVar()
        self.console_input = ttk.Entry(crow, textvariable=self.console_input_var)
        self.console_input.pack(side="left", fill="x", expand=True)
        self.console_input.bind("<Return>", self._console_submit)
        ttk.Button(crow, text="执行", command=self._console_submit).pack(side="left", padx=(6, 0))
        tools_wrap(
            con,
            "命令：help / status / detect / login / logout / nat / quality / update / stars / about / guide / tools / clear / quit",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(4, 0))

        natf = ttk.LabelFrame(self._tools_inner, text="NAT 类型检测", padding=6)
        natf.pack(fill="x", pady=(6, 0))
        self.nat_status_var = tk.StringVar(value="尚未检测")
        tools_var_label(natf, self.nat_status_var).pack(anchor="w", fill="x")
        self.nat_btn = ttk.Button(natf, text="检测 NAT 类型", command=self._start_nat_check)
        self.nat_btn.pack(anchor="w", pady=(6, 0))
        tools_wrap(
            natf,
            "通过公共 STUN 服务器简测公网映射端口，判断对称/非对称 NAT；无需自建服务器。",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(4, 0))

        qf = ttk.LabelFrame(self._tools_inner, text="网络质量检测", padding=6)
        qf.pack(fill="x", pady=(6, 0))
        self.quality_status_var = tk.StringVar(value="尚未检测")
        tools_var_label(qf, self.quality_status_var).pack(anchor="w", fill="x")
        self.quality_result_var = tk.StringVar(value="")
        tools_var_label(qf, self.quality_result_var).pack(anchor="w", fill="x", pady=(4, 0))
        self.quality_btn = ttk.Button(
            qf, text="检测网络质量", command=self._start_quality_check,
        )
        self.quality_btn.pack(anchor="w", pady=(6, 0))
        tools_wrap(
            qf,
            "一键测试下载/上传速度、主流网站响应和常见游戏服务延迟；测速会消耗约 10 MB 流量，使用公共节点，无需自建服务器。",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(4, 0))

        upd = ttk.LabelFrame(self._tools_inner, text="GitHub 更新", padding=6)
        upd.pack(fill="x", pady=(6, 0))
        self.update_check_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            upd, text="启动后自动检测 GitHub 更新", variable=self.update_check_var,
            command=self._on_update_check_toggle,
        ).pack(anchor="w")
        self.update_status_var = tk.StringVar(value="尚未检测")
        tools_var_label(upd, self.update_status_var).pack(anchor="w", fill="x", pady=(4, 0))
        self.star_status_var = tk.StringVar(value="项目 Star：尚未获取")
        tools_var_label(upd, self.star_status_var).pack(anchor="w", fill="x", pady=(2, 0))
        urow = ttk.Frame(upd)
        urow.pack(fill="x", pady=(6, 0))
        ttk.Button(
            urow, text="立即检测", command=lambda: self._check_updates(manual=True),
        ).pack(side="left")
        self.update_link_btn = ttk.Button(
            urow, text="打开下载页", command=self._open_update_page, state="disabled",
        )
        self.update_link_btn.pack(side="left", padx=(6, 0))
        tools_wrap(
            upd,
            "从 GitHub Releases 获取最新版本，并显示本项目 Star 数，无需自建服务器；取消上方勾选即可关闭自动更新检测。",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(4, 0))

        abt = ttk.LabelFrame(self._tools_inner, text="关于软件", padding=6)
        abt.pack(fill="x", pady=(6, 0))
        ttk.Button(abt, text="打开关于窗口", command=self._show_about).pack(anchor="w")
        tools_wrap(
            abt,
            "查看当前版本、功能说明和开源仓库链接。",
            foreground="#777777",
        ).pack(anchor="w", fill="x", pady=(4, 0))

        self._tools_inner.bind("<Configure>", self._on_tools_inner_configure)
        self._tools_canvas.bind("<Configure>", self._on_tools_canvas_configure)
        self._console_write("工具面板已就绪。输入 help 查看可用命令。")

    def _on_tools_inner_configure(self, event=None):
        try:
            self._tools_canvas.configure(scrollregion=self._tools_canvas.bbox("all"))
        except Exception:
            pass

    def _on_tools_canvas_configure(self, event):
        try:
            self._tools_canvas.itemconfigure(self._tools_canvas_window, width=event.width)
            wrap_w = max(150, event.width - 24)
            for lbl in self._tools_wrap_labels:
                try:
                    lbl.configure(wraplength=wrap_w)
                except Exception:
                    pass
        except Exception:
            pass

    def _toggle_tools(self):
        if self._tools_open:
            self._close_tools_panel()
        else:
            self._open_tools_panel()

    def _open_tools_panel(self):
        if self._tools_open:
            return
        self._tools_open = True
        self._tools_panel.pack(side="right", fill="y", padx=(8, 0))
        self.tools_toggle_btn.configure(text="◂ 收起工具")
        try:
            scale = self._scale
            x = max(0, self.root.winfo_x())
            y = max(0, self.root.winfo_y())
            w = max(1, self.root.winfo_width())
            h = max(1, self.root.winfo_height())
            sw = max(1, self.root.winfo_screenwidth())
            margin = int(20 * scale)
            add = self._tools_panel_width + int(8 * scale)
            min_w = min(self._base_min_width + add, sw - margin, sw)
            self.root.minsize(min_w, self._base_min_height)
            new_w = min(max(w, min_w, w + add), sw - margin, sw)
            new_x = max(0, min(x, sw - margin - new_w))
            if new_w > w or new_x != x:
                self._pre_tools_geometry = (w, h, x, y)
                self.root.geometry("%dx%d+%d+%d" % (new_w, h, new_x, y))
        except Exception:
            pass
        try:
            self._tools_canvas.update_idletasks()
            self.console_input.focus_set()
        except Exception:
            pass

    def _close_tools_panel(self):
        if not self._tools_open:
            return
        self._tools_open = False
        try:
            self._tools_panel.pack_forget()
            self.root.minsize(self._base_min_width, self._base_min_height)
        except Exception:
            pass
        self.tools_toggle_btn.configure(text="工具面板 ▸")
        if self._pre_tools_geometry:
            w, h, x, y = self._pre_tools_geometry
            self._pre_tools_geometry = None
            try:
                scale = self._scale
                sw = max(1, self.root.winfo_screenwidth())
                x = max(0, min(x, sw - int(20 * scale) - w))
                self.root.geometry("%dx%d+%d+%d" % (w, h, x, y))
            except Exception:
                pass

    def _console_write(self, text):
        if not hasattr(self, "console_text"):
            return
        try:
            self.console_text.configure(state="normal")
            self.console_text.insert("end", (text or "").rstrip() + "\n")
            lines = int(self.console_text.index("end-1c").split(".")[0])
            if lines > 500:
                self.console_text.delete("1.0", "100.0")
            self.console_text.see("end")
            self.console_text.configure(state="disabled")
        except Exception:
            pass

    def _console_submit(self, event=None):
        cmd = self.console_input_var.get().strip()
        self.console_input_var.set("")
        if cmd:
            self._console_write("> " + cmd)
            self._console_run(cmd)
        return "break"

    def _console_run(self, line):
        parts = line.split()
        cmd = parts[0].lower() if parts else ""
        if cmd in ("help", "?"):
            self._console_write(
                "可用命令：\n"
                "help：查看帮助\n"
                "status：查看当前状态\n"
                "detect：检测网络\n"
                "login：立即登录\n"
                "logout：退出登录\n"
                "nat：NAT 类型检测\n"
                "quality：网络质量检测（测速/网站/游戏延迟）\n"
                "update：检查 GitHub 更新\n"
                "stars：刷新 GitHub Star 数\n"
                "about：打开关于窗口\n"
                "guide：打开使用引导\n"
                "tools：展开或收起工具面板\n"
                "clear：清空控制台\n"
                "quit：退出程序"
            )
        elif cmd == "clear":
            try:
                self.console_text.configure(state="normal")
                self.console_text.delete("1.0", "end")
                self.console_text.configure(state="disabled")
            except Exception:
                pass
        elif cmd == "status":
            acct = self.user_var.get().strip() or "(未填写)"
            auto_exit = "已开启（%s 分钟）" % self.auto_exit_min_var.get() if self.auto_exit_var.get() else "已关闭"
            update = "已开启" if self.update_check_var.get() else "已关闭"
            self._console_write(
                "版本：v%s\n状态：%s\n账号：%s\n上次操作：%s\n登录后自动退出：%s\n更新检测：%s"
                % (APP_VERSION, self.status_label.cget("text"), acct, self.last_var.get(), auto_exit, update)
            )
        elif cmd == "detect":
            self._console_write("开始检测网络，结果会显示在运行日志和状态区。")
            self._detect_network()
        elif cmd == "login":
            self._console_write("开始登录校园网...")
            self._start_login(interactive=False)
        elif cmd == "logout":
            self._console_write("正在发起退出登录确认...")
            self._logout_clicked()
        elif cmd == "nat":
            self._start_nat_check()
        elif cmd == "quality":
            self._start_quality_check()
        elif cmd == "update":
            self._check_updates(manual=True)
        elif cmd == "stars":
            self._check_stars()
        elif cmd == "about":
            self._show_about()
        elif cmd == "guide":
            self._open_onboarding()
        elif cmd == "tools":
            self._toggle_tools()
        elif cmd in ("quit", "exit"):
            self._quit()
        else:
            self._console_write("未知命令：%s\n输入 help 查看可用命令。" % cmd)

    def _start_nat_check(self):
        if self._nat_running:
            self._console_write("NAT 检测正在进行中，请稍候...")
            return
        self._nat_running = True
        self.nat_btn.configure(state="disabled")
        self.nat_status_var.set("检测中：正在查询公共 STUN 服务器...")
        self._append_log("开始 NAT 类型检测（公共 STUN）...")
        self._console_write("开始 NAT 类型检测，请稍候...")

        def worker():
            try:
                res = nettools.detect_nat(log=lambda msg: self.ui_q.put(("log", msg)))
            except Exception as exc:
                res = {"ok": False, "kind": "检测失败", "detail": "NAT 检测异常：%s" % exc, "mappings": [], "errors": []}
            self.ui_q.put(("nat_result", res))

        threading.Thread(target=worker, daemon=True).start()

    def _on_nat_result(self, res):
        self._nat_running = False
        self.nat_btn.configure(state="normal")
        if res.get("ok"):
            kind = res.get("kind", "未知")
            ip = res.get("public_ip", "")
            port = res.get("public_port", "")
            local = res.get("local_ip", "")
            count = res.get("mapping_count", 0)
            text = "类型：%s\n公网映射：%s:%s\n本地地址：%s\nSTUN 样本：%d 个" % (kind, ip, port, local, count)
            self.nat_status_var.set(text)
            full = "NAT 简测：%s\n%s\n%s" % (kind, text, res.get("detail", ""))
            self._append_log(full)
            self._console_write(full)
        else:
            msg = res.get("kind", "检测失败")
            detail = res.get("detail", "")
            self.nat_status_var.set("检测失败：%s\n%s" % (msg, detail))
            self._append_log("NAT 简测失败：%s %s" % (msg, detail))
            self._console_write("NAT 简测失败：%s\n%s" % (msg, detail))
        errors = res.get("errors") or []
        if errors:
            self._append_log("NAT 检测告警：%s" % "；".join(errors[:3]))
            self._console_write("NAT 检测告警：%s" % "；".join(errors[:3]))

    def _start_quality_check(self):
        if self._quality_running:
            self._console_write("网络质量检测正在进行中，请稍候...")
            return
        self._quality_running = True
        self.quality_btn.configure(state="disabled")
        self.quality_result_var.set("")
        self.quality_status_var.set("检测中：正在测试网站、游戏延迟与测速...")
        self._append_log("开始网络质量检测（测速 + 网站/游戏延迟）...")
        self._console_write("开始检测网络质量，请稍候...")

        def worker():
            try:
                res = nettools.detect_quality(log=lambda msg: self.ui_q.put(("log", msg)))
            except Exception as exc:
                res = {"ok": False, "error": "检测异常：%s" % exc}
            self.ui_q.put(("quality_result", res))

        threading.Thread(target=worker, daemon=True).start()

    def _format_quality_result(self, res):
        def fmt_item(item):
            if item.get("ok"):
                return "%d ms" % int(round(item.get("ms", 0)))
            return "失败"

        speed = res.get("speed") or {}
        dl = speed.get("download_mbps")
        ul = speed.get("upload_mbps")
        lines = [
            "下载：%s    上传：%s" % (
                ("%.1f Mbps" % dl) if dl is not None else "失败",
                ("%.1f Mbps" % ul) if ul is not None else "失败",
            )
        ]
        sites = res.get("sites") or []
        if sites:
            lines.append("网站：" + " · ".join(
                "%s %s" % (s.get("name", "?"), fmt_item(s)) for s in sites
            ))
        games = res.get("games") or []
        if games:
            lines.append("游戏：" + " · ".join(
                "%s %s" % (g.get("name", "?"), fmt_item(g)) for g in games
            ))
        return "\n".join(lines)

    def _on_quality_result(self, res):
        self._quality_running = False
        self.quality_btn.configure(state="normal")
        if not res.get("ok"):
            detail = res.get("error") or "所有检测项目均失败，请检查网络连接后重试。"
            self.quality_status_var.set("检测失败")
            self.quality_result_var.set(detail)
            self._append_log("网络质量检测失败：%s" % detail)
            self._console_write("网络质量检测失败：%s" % detail)
            return
        summary = self._format_quality_result(res)
        self.quality_status_var.set("检测完成")
        self.quality_result_var.set(summary)
        full = "网络质量检测结果：\n%s" % summary
        self._append_log(full)
        self._console_write(full)
        errors = (res.get("speed") or {}).get("errors") or []
        if errors:
            msg = "网络质量检测告警：%s" % "；".join(errors[:2])
            self._append_log(msg)
            self._console_write(msg)

    def _version_tuple(self, value):
        raw = str(value or "").strip().lower()
        if raw.startswith("v"):
            raw = raw[1:]
        raw = raw.split("-", 1)[0].split("+", 1)[0]
        parts = []
        for piece in raw.split("."):
            m = re.match(r"\d+", piece)
            parts.append(int(m.group()) if m else 0)
        while len(parts) < 3:
            parts.append(0)
        return tuple(parts[:3])

    def _auto_check_updates(self):
        if self._onboarding_win is not None:
            try:
                self.root.after(5000, self._auto_check_updates)
            except Exception:
                pass
            return
        if not self.update_check_var.get():
            self.update_status_var.set("自动更新检测已关闭")
            return
        self._check_updates(manual=False)

    def _on_update_check_toggle(self):
        enabled = bool(self.update_check_var.get())
        self.cfg["update_check_enabled"] = enabled
        save_config(self.cfg)
        if enabled:
            self._append_log("GitHub 自动更新检测已开启")
            self._console_write("GitHub 自动更新检测已开启")
        else:
            self.update_status_var.set("自动更新检测已关闭")
            self._append_log("GitHub 自动更新检测已关闭")
            self._console_write("GitHub 自动更新检测已关闭")

    def _check_stars(self):
        if self._star_check_running:
            return
        self._star_check_running = True
        self.star_status_var.set("项目 Star：正在获取...")

        def worker():
            try:
                request = urllib.request.Request(
                    GITHUB_REPO_API,
                    headers={
                        "User-Agent": "%s/%s" % (APP_NAME, APP_VERSION),
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": "2022-11-28",
                    },
                )
                with urllib.request.urlopen(request, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                count = int(data.get("stargazers_count"))
                if count < 0:
                    count = 0
                payload = {"ok": True, "stars": count}
            except Exception as exc:
                payload = {"ok": False, "error": str(exc)[:300]}
            self.ui_q.put(("star_result", payload))

        threading.Thread(target=worker, daemon=True).start()

    def _on_star_result(self, payload):
        self._star_check_running = False
        if payload.get("ok"):
            count = int(payload.get("stars", 0))
            self.star_status_var.set("项目 Star：%s" % format(count, ","))
        else:
            text = "获取失败"
            self.star_status_var.set("项目 Star：%s" % text)
            self._append_log("获取 GitHub Star 数失败：%s" % payload.get("error", "未知错误"))

    def _check_updates(self, manual=True):
        if self._update_check_running:
            if manual:
                self._append_log("更新检测正在进行中，请稍候...")
            return
        self._update_check_running = True
        self.update_status_var.set("正在检测 GitHub 更新...")
        if manual:
            self._console_write("开始检测 GitHub 更新...")
            self._check_stars()

        def worker():
            try:
                request = urllib.request.Request(
                    GITHUB_LATEST_API,
                    headers={
                        "User-Agent": "%s/%s" % (APP_NAME, APP_VERSION),
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": "2022-11-28",
                    },
                )
                with urllib.request.urlopen(request, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                tag = str(data.get("tag_name") or "").strip()
                url = str(data.get("html_url") or GITHUB_RELEASES_URL).strip()
                name = str(data.get("name") or tag or "").strip()
                if tag and self._version_tuple(tag) > self._version_tuple(APP_VERSION):
                    payload = {"kind": "available", "latest": tag, "url": url, "name": name, "manual": manual}
                else:
                    payload = {"kind": "latest", "latest": tag or "未知", "url": url, "manual": manual}
            except Exception as exc:
                payload = {"kind": "error", "manual": manual, "error": str(exc)[:300]}
            self.ui_q.put(("update_result", payload))

        threading.Thread(target=worker, daemon=True).start()

    def _on_update_result(self, payload):
        self._update_check_running = False
        kind = payload.get("kind")
        manual = bool(payload.get("manual"))
        if kind == "available":
            tag = payload.get("latest", "")
            self._update_latest_url = payload.get("url", GITHUB_RELEASES_URL)
            text = "发现新版本 %s（当前 v%s）" % (tag, APP_VERSION)
            self.update_status_var.set(text)
            self.update_link_btn.configure(state="normal")
            self._append_log(text)
            self._console_write(text)
            if messagebox.askyesno("发现新版本", "%s\n\n是否打开下载页面？" % text, parent=self.root):
                self._open_update_page()
        elif kind == "latest":
            latest = payload.get("latest", "")
            if latest and self._version_tuple(latest) == self._version_tuple(APP_VERSION):
                text = "已是最新版本：v%s" % APP_VERSION
            elif latest:
                text = "GitHub 最新：%s；当前：v%s（本地版本更新）" % (latest, APP_VERSION)
            else:
                text = "已连接 GitHub，但未能读取版本标签"
            self._update_latest_url = payload.get("url", GITHUB_RELEASES_URL)
            self.update_status_var.set(text)
            self.update_link_btn.configure(state="normal")
            self._append_log(text)
            self._console_write(text)
            if manual:
                messagebox.showinfo("更新检测", text, parent=self.root)
        else:
            text = "更新检测失败：%s" % payload.get("error", "未知错误")
            self.update_status_var.set(text)
            self._append_log(text)
            self._console_write(text)
            if manual:
                messagebox.showwarning("更新检测失败", text, parent=self.root)

    def _open_update_page(self):
        url = self._update_latest_url or GITHUB_RELEASES_URL
        try:
            webbrowser.open(url)
            self._append_log("已在系统浏览器中打开：%s" % url)
        except Exception as exc:
            self._append_log("打开下载页失败：%s" % exc)
            messagebox.showerror("错误", "无法打开浏览器：%s" % exc, parent=self.root)

    def _show_about(self):
        if self._about_win is not None:
            try:
                if self._about_win.winfo_exists():
                    self._about_win.deiconify()
                    self._about_win.lift()
                    self._about_win.focus_force()
                    return
            except Exception:
                pass
            self._about_win = None
        scale = self._scale
        sw = max(1, self.root.winfo_screenwidth())
        sh = max(1, self.root.winfo_screenheight())
        w = min(int(540 * scale), max(int(360 * scale), sw - int(80 * scale)), sw)
        h = min(int(390 * scale), max(int(260 * scale), sh - int(120 * scale)), sh)
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 3)
        win = tk.Toplevel(self.root)
        self._about_win = win
        win.title("关于软件")
        win.geometry("%dx%d+%d+%d" % (w, h, x, y))
        win.resizable(False, False)
        win.transient(self.root)

        def close():
            self._about_win = None
            try:
                win.grab_release()
            except Exception:
                pass
            try:
                win.destroy()
            except Exception:
                pass

        win.protocol("WM_DELETE_WINDOW", close)
        box = ttk.Frame(win, padding=(18, 16, 18, 12))
        box.pack(fill="both", expand=True)
        tk.Label(
            box, text="南通职业大学校园网自动登录",
            font=("Microsoft YaHei UI", 15, "bold"), anchor="w",
        ).pack(anchor="w")
        ttk.Label(box, text="版本：v%s" % APP_VERSION).pack(anchor="w", pady=(6, 0))
        wrap = max(220, w - 48)
        body = (
            "功能：校园网自动登录、退出登录、密码本、首次使用引导、系统托盘常驻、"
            "登录后自动退出、命令行控制台、NAT 简测、网络质量检测、GitHub 更新与 Star 检测。\n"
            "账号密码使用 Windows DPAPI 加密保存在本机；更新检测使用 GitHub 公开 Releases，无需自建服务器。\n"
            "开源仓库：https://github.com/s4Tfff/schoolwifilogin\n"
            "许可证：MIT\n"
            "注意：本工具仅供登录本人账号及已获授权的校园网使用。"
        )
        ttk.Label(box, text=body, wraplength=wrap, justify="left", foreground="#333333").pack(anchor="w", fill="x", pady=(10, 0))
        btns = ttk.Frame(box)
        btns.pack(anchor="w", pady=(14, 0))
        ttk.Button(btns, text="打开 GitHub 仓库", command=lambda: webbrowser.open("https://github.com/%s" % GITHUB_REPO)).pack(side="left")
        ttk.Button(btns, text="关闭", command=close).pack(side="left", padx=(8, 0))
        try:
            win.update_idletasks()
            win.grab_set()
            win.focus_force()
        except Exception:
            pass

    def _to_placeholders(self):
        text = self.curl_text.get("1.0", "end").strip()
        if not text:
            messagebox.showinfo("提示", "请先粘贴 cURL 内容")
            return
        user = self.user_var.get().strip()
        pwd = self.pwd_var.get()
        new = text
        for value, token in (
            (pwd, "{password}"),
            (urllib.parse.quote_plus(pwd), "{password_enc}") if pwd else ("", ""),
            (urllib.parse.quote_plus(pwd).replace("+", "%20"), "{password_enc}") if pwd else ("", ""),
        ):
            if value:
                new = _replace_outside_placeholders(new, value, token)
        for value, token in (
            (user, "{username}"),
            (urllib.parse.quote_plus(user), "{username_enc}") if user else ("", ""),
            (urllib.parse.quote_plus(user).replace("+", "%20"), "{username_enc}") if user else ("", ""),
        ):
            if value:
                new = _replace_outside_placeholders(new, value, token)
        self.curl_text.delete("1.0", "end")
        self.curl_text.insert("1.0", new)
        self._append_log("已尝试把 cURL 中的账号密码替换为占位符，请检查文本确认无误后保存。")

    # ---------- 密码本 ----------
    def _accounts(self):
        return [a for a in self.cfg.get("accounts", []) if isinstance(a, dict) and a.get("username")]

    def _account_by_name(self, name):
        for a in self._accounts():
            if a.get("username") == name:
                return a
        return None

    def _refresh_account_list(self, select=""):
        names = [a["username"] for a in self._accounts()]
        self.account_combo["values"] = names
        self.account_var.set(select if select in names else "")

    def _apply_active_account(self, name, log_it=True):
        rec = self._account_by_name(name)
        if not rec:
            return False
        pwd = security.unprotect(rec.get("password_enc", ""))
        self.user_var.set(rec["username"])
        self.pwd_var.set(pwd)
        self.password = pwd
        self.cfg["active_account"] = rec["username"]
        self.cfg["username"] = rec["username"]
        self.cfg["password_enc"] = rec.get("password_enc", "")
        save_config(self.cfg)
        self._refresh_account_list(select=rec["username"])
        if log_it:
            self._append_log("已切换到账号：%s" % rec["username"])
        return True

    def _on_account_select(self, event=None):
        name = (self.account_var.get() or "").strip()
        if name:
            self._apply_active_account(name)

    def _on_save_account(self):
        user = self.user_var.get().strip()
        pwd = self.pwd_var.get()
        if not user or not pwd:
            messagebox.showwarning("提示", "请先填写账号和密码")
            return
        enc = security.protect(pwd)
        if not enc:
            messagebox.showerror("错误", "密码加密保存失败，无法写入密码本")
            return
        accounts = [dict(a) for a in self._accounts()]
        rec = next((a for a in accounts if a.get("username") == user), None)
        if rec is None:
            accounts.append({"username": user, "password_enc": enc})
            action = "新增"
        else:
            rec["password_enc"] = enc
            action = "更新"
        self.cfg["accounts"] = accounts
        self.cfg["active_account"] = user
        self.cfg["username"] = user
        self.cfg["password_enc"] = enc
        self.password = pwd
        save_config(self.cfg)
        self._refresh_account_list(select=user)
        self._append_log("账号 %s 已%s到密码本，并设为当前登录账号" % (user, action))

    def _on_delete_account(self):
        user = self.user_var.get().strip()
        rec = self._account_by_name(user)
        if not rec:
            messagebox.showinfo("提示", "当前填写的账号不在密码本中")
            return
        if not messagebox.askyesno("确认删除", "确定从密码本中删除账号 %s 吗？" % user):
            return
        accounts = [dict(a) for a in self._accounts() if a.get("username") != user]
        self.cfg["accounts"] = accounts
        save_config(self.cfg)
        if accounts:
            nxt = accounts[0]["username"]
            self._apply_active_account(nxt, log_it=False)
            self._append_log("已从密码本删除账号 %s，并切换到账号 %s" % (user, nxt))
        else:
            self.cfg["active_account"] = ""
            self.cfg["username"] = ""
            self.cfg["password_enc"] = ""
            save_config(self.cfg)
            self.user_var.set("")
            self.pwd_var.set("")
            self.password = ""
            self._refresh_account_list()
            self._append_log("已从密码本删除账号 %s，密码本已清空" % user)

    # ---------- 日志与状态 ----------
    def _append_log(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", "[%s] %s\n" % (ts, msg))
        try:
            lines = int(self.log_text.index("end-1c").split(".")[0])
            if lines > 800:
                self.log_text.delete("1.0", "200.0")
        except Exception:
            pass
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _set_status(self, text, color):
        self.status_label.configure(text=text, fg=color)

    def _set_buttons_enabled(self, enabled):
        state = "normal" if enabled else "disabled"
        self.detect_btn.configure(state=state)
        self.login_btn.configure(state=state)
        self.logout_btn.configure(state=state)

    # ---------- 事件泵（后台线程 -> 界面） ----------
    def _pump(self):
        try:
            while True:
                kind, payload = self.ui_q.get_nowait()
                if kind == "log":
                    self._append_log(payload)
                elif kind == "result":
                    self._on_login_result(payload)
                elif kind == "logout_result":
                    self._on_logout_result(payload)
                elif kind == "netcheck":
                    self._on_netcheck(payload)
                elif kind == "nat_result":
                    self._on_nat_result(payload)
                elif kind == "quality_result":
                    self._on_quality_result(payload)
                elif kind == "update_result":
                    self._on_update_result(payload)
                elif kind == "star_result":
                    self._on_star_result(payload)
                elif kind == "tray":
                    self._on_tray_action(payload)
        except queue.Empty:
            pass
        try:
            self.root.after(120, self._pump)
        except Exception:
            pass

    def _on_netcheck(self, online):
        self._detecting = False
        self.detect_btn.configure(state="normal")
        if not self.worker_running:
            if online:
                self._set_status("● 在线", "#1a7f37")
            else:
                self._set_status("● 未登录 / 离线", "#c62828")

    def _on_login_result(self, res):
        self.worker_running = False
        self._set_buttons_enabled(True)
        now = datetime.now().strftime("%H:%M:%S")
        self.last_var.set("上次登录 %s：%s" % (now, res.message))
        if res.ok or res.online:
            self._set_status("● 在线", "#1a7f37")
        else:
            self._set_status("● 未登录 / 离线", "#c62828")
        dirty = False
        if res.discovered_portal and res.discovered_portal != self.cfg.get("last_portal", ""):
            self.cfg["last_portal"] = res.discovered_portal
            dirty = True
        if res.service and res.service != self.cfg.get("last_service", ""):
            self.cfg["last_service"] = res.service
            dirty = True
        if dirty:
            save_config(self.cfg)
        if res.ok or res.online:
            self._schedule_auto_exit()

    def _on_tray_action(self, act):
        if act == "show":
            self._show_window()
        elif act == "login":
            self._start_login(interactive=False)
        elif act == "logout":
            self._show_window()
            self._logout_clicked()
        elif act == "quit":
            self._quit()

    # ---------- 动作 ----------
    def _detect_network(self):
        if self._detecting:
            return
        self._detecting = True
        self.detect_btn.configure(state="disabled")
        self._append_log("正在检测网络...")

        def work():
            try:
                online, cands = portal.check_online()
                if online:
                    self.ui_q.put(("log", "检测结果：网络已在线"))
                elif cands:
                    self.ui_q.put(("log", "检测结果：未联网，发现认证门户 %s" % cands[0]))
                else:
                    self.ui_q.put(("log", "检测结果：无法访问网络（未连接校园网？）"))
                self.ui_q.put(("netcheck", online))
            except Exception as exc:
                self.ui_q.put(("log", "检测失败: %s" % exc))
                self.ui_q.put(("netcheck", False))

        threading.Thread(target=work, daemon=True).start()

    def _collect_runtime_cfg(self):
        return {
            "username": self.user_var.get().strip(),
            "password": self.pwd_var.get(),
            "mode": self.mode_var.get(),
            "portal_url": self.portal_var.get().strip(),
            "custom_curl": self.curl_text.get("1.0", "end").strip(),
            "service": self.service_var.get(),
            "last_service": self.cfg.get("last_service", ""),
            "last_portal": self.cfg.get("last_portal", ""),
        }

    def _start_login(self, interactive=True):
        if self.worker_running:
            self._append_log("登录任务正在进行中，请稍候...")
            return
        cfg = self._collect_runtime_cfg()
        if not cfg["username"] or not cfg["password"]:
            self._append_log("请先填写账号和密码")
            if interactive:
                messagebox.showwarning("提示", "请先填写账号和密码")
            return
        self.worker_running = True
        self.last_check_ts = time.time()
        self._set_status("● 检测/登录中...", "#b26a00")
        self._set_buttons_enabled(False)
        threading.Thread(target=self._login_worker, args=(cfg,), daemon=True).start()

    def _login_worker(self, cfg):
        def log(msg):
            self.ui_q.put(("log", msg))

        try:
            res = portal.perform_login(cfg, log)
        except Exception as exc:
            log("发生未预期错误: %r" % exc)
            res = portal.LoginResult(False, "发生错误: %s" % exc)
        self.ui_q.put(("result", res))

    # ---------- 退出登录 ----------
    def _logout_clicked(self):
        if self.worker_running:
            self._append_log("任务正在进行中，请稍候...")
            return
        if not messagebox.askyesno(
            "退出登录", "确定要退出校园网登录吗？\n退出后本机将断开校园网连接，需要重新登录才能上网。",
        ):
            return
        self._start_logout()

    def _start_logout(self):
        if self.worker_running:
            self._append_log("任务正在进行中，请稍候...")
            return
        cfg = self._collect_runtime_cfg()
        self.worker_running = True
        self._set_status("● 退出登录中...", "#b26a00")
        self._set_buttons_enabled(False)
        threading.Thread(target=self._logout_worker, args=(cfg,), daemon=True).start()

    def _logout_worker(self, cfg):
        def log(msg):
            self.ui_q.put(("log", msg))

        try:
            res = portal.perform_logout(cfg, log)
        except Exception as exc:
            log("退出登录出错: %r" % exc)
            res = portal.LoginResult(False, "退出登录出错: %s" % exc)
        self.ui_q.put(("logout_result", res))

    def _on_logout_result(self, res):
        self.worker_running = False
        self._set_buttons_enabled(True)
        now = datetime.now().strftime("%H:%M:%S")
        self.last_var.set("上次操作 %s：%s" % (now, res.message))
        if res.ok:
            self.last_check_ts = time.time()
            self._set_status("● 未登录 / 离线", "#c62828")
            self._append_log("退出登录：%s" % res.message)
            if self._cancel_auto_exit():
                self._append_log("已取消原定的自动退出计划")
            if self.periodic_var.get():
                try:
                    interval = max(1, int(str(self.interval_var.get()).strip()))
                except Exception:
                    interval = 10
                self._append_log(
                    "提示：已开启定时检测，%d 分钟后将自动检测并重新登录；"
                    "如需保持离线，请取消勾选“定时检测”并点击“保存设置”。" % interval
                )
        else:
            self._append_log(res.message)
            if res.online:
                self._set_status("● 在线", "#1a7f37")

    # ---------- 登录后自动退出 ----------
    def _update_auto_exit_btn_text(self):
        enabled = bool(self.auto_exit_var.get())
        self.auto_exit_btn.configure(text="登录后自动退出：已开启" if enabled else "登录后自动退出：已关闭")

    def _get_auto_exit_minutes(self):
        try:
            m = int(str(self.auto_exit_min_var.get()).strip())
        except Exception:
            m = 1
        return min(1440, max(1, m))

    def _cancel_auto_exit(self):
        if self._auto_exit_job is None:
            return False
        try:
            self.root.after_cancel(self._auto_exit_job)
        except Exception:
            pass
        self._auto_exit_job = None
        return True

    def _on_auto_exit_toggle(self):
        enabled = bool(self.auto_exit_var.get())
        minutes = self._get_auto_exit_minutes()
        self.auto_exit_min_var.set(str(minutes))
        self._update_auto_exit_btn_text()
        self.cfg["auto_exit_enabled"] = enabled
        self.cfg["auto_exit_minutes"] = minutes
        save_config(self.cfg)
        if enabled:
            self._append_log("登录后自动退出已开启：登录成功后 %d 分钟自动退出程序" % minutes)
        else:
            self._cancel_auto_exit()
            self._append_log("登录后自动退出已关闭")

    def _schedule_auto_exit(self):
        self._cancel_auto_exit()
        if not self.auto_exit_var.get():
            return
        minutes = self._get_auto_exit_minutes()
        self.auto_exit_min_var.set(str(minutes))
        self._auto_exit_job = self.root.after(minutes * 60 * 1000, self._auto_exit_fire)
        self._append_log(
            "已设置：%d 分钟后自动退出程序（期间可点击“登录后自动退出”按钮关闭或修改分钟数）" % minutes
        )

    def _auto_exit_fire(self):
        self._auto_exit_job = None
        self._append_log("已到自动退出时间，程序即将退出。")
        self._quit()

    def _on_startup(self):
        if not self.cfg.get("onboarding_done", False):
            self._append_log("首次启动：请完成使用引导，或点击“跳过引导”。")
            return
        if not self.auto_start_var.get():
            self._append_log("程序已启动。点击“检测网络”或“立即登录”开始。")
            return
        if self.user_var.get().strip() and self.pwd_var.get():
            self._append_log("程序启动，开始自动检测网络...")
            self._start_login(interactive=False)
        else:
            self._append_log("尚未配置账号密码，请填写账号密码并点击“保存设置”。")

    def _tick(self):
        try:
            if self.periodic_var.get() and not self.worker_running:
                try:
                    interval = max(1, int(str(self.interval_var.get()).strip()))
                except Exception:
                    interval = 10
                now = time.time()
                if self.last_check_ts == 0.0:
                    self.last_check_ts = now
                elif now - self.last_check_ts >= interval * 60:
                    self.last_check_ts = now
                    if self.user_var.get().strip() and self.pwd_var.get():
                        self._append_log("定时检测（每 %d 分钟）：检查网络状态..." % interval)
                        self._start_login(interactive=False)
        finally:
            try:
                self.root.after(1000, self._tick)
            except Exception:
                pass

    def _save(self):
        cfg = self.cfg
        user = self.user_var.get().strip()
        pwd = self.pwd_var.get()
        mode = self.mode_var.get()
        curl = self.curl_text.get("1.0", "end").strip()
        if mode == "custom":
            if not curl:
                self._append_log("自定义请求模式下请先粘贴 cURL 内容")
                messagebox.showwarning("提示", "自定义请求模式下请先粘贴 cURL 内容")
                return
            try:
                portal.parse_curl(curl)
            except Exception as exc:
                self._append_log("cURL 解析失败：%s" % exc)
                messagebox.showerror("cURL 解析失败", str(exc))
                return
        try:
            interval = int(str(self.interval_var.get()).strip())
            interval = min(1440, max(1, interval))
        except Exception:
            interval = 10
        self.interval_var.set(str(interval))

        old_auto = bool(cfg.get("autostart", False))
        want_auto = bool(self.autostart_var.get())
        if want_auto != old_auto:
            try:
                set_autostart(want_auto)
                cfg["autostart"] = want_auto
                self._append_log("开机自启动已%s" % ("开启" if want_auto else "关闭"))
            except Exception as exc:
                self._append_log("设置开机自启动失败: %s" % exc)
                self.autostart_var.set(old_auto)

        if user and pwd:
            enc = security.protect(pwd)
            if enc:
                accounts = [dict(a) for a in self._accounts()]
                rec = next((a for a in accounts if a.get("username") == user), None)
                if rec is None:
                    accounts.append({"username": user, "password_enc": enc})
                else:
                    rec["password_enc"] = enc
                cfg["accounts"] = accounts
                cfg["active_account"] = user
                cfg["username"] = user
                cfg["password_enc"] = enc
                self.password = pwd
                self._refresh_account_list(select=user)
            else:
                self._append_log("警告：密码加密保存失败，账号未写入密码本")
        elif user or pwd:
            self._append_log("账号或密码有一项为空，本次未更新密码本")

        cfg["mode"] = self.mode_var.get()
        cfg["portal_url"] = self.portal_var.get().strip()
        cfg["custom_curl"] = self.curl_text.get("1.0", "end").strip()
        cfg["service"] = self.service_var.get()
        cfg["auto_on_start"] = bool(self.auto_start_var.get())
        cfg["periodic_enabled"] = bool(self.periodic_var.get())
        cfg["interval_min"] = interval
        minutes = self._get_auto_exit_minutes()
        self.auto_exit_min_var.set(str(minutes))
        cfg["auto_exit_enabled"] = bool(self.auto_exit_var.get())
        cfg["auto_exit_minutes"] = minutes
        cfg["update_check_enabled"] = bool(self.update_check_var.get())
        self._update_auto_exit_btn_text()
        if not cfg["auto_exit_enabled"]:
            if self._cancel_auto_exit():
                self._append_log("已取消原定的自动退出计划")
        elif self._auto_exit_job is not None:
            self._schedule_auto_exit()

        save_config(cfg)
        self._append_log("设置已保存（配置文件：%s）" % CONFIG_PATH)

    # ---------- 托盘与关闭 ----------
    def _start_tray(self):
        try:
            from tray import TrayIcon
            self.tray = TrayIcon(
                "南通职业大学校园网自动登录：双击打开主窗口", lambda act: self.ui_q.put(("tray", act)),
            )
            self.tray.start()
        except Exception as exc:
            self.tray = None
            self._append_log("系统托盘初始化失败（关闭窗口将直接退出）: %s" % exc)

    def _show_window(self):
        try:
            self.root.deiconify()
            self.root.state("normal")
            self.root.lift()
            self.root.attributes("-topmost", True)
            self.root.after(300, lambda: self.root.attributes("-topmost", False))
            self.root.focus_force()
        except Exception:
            pass

    def _on_close(self):
        if self.tray is not None:
            self.root.withdraw()
            if not self._hidden_logged:
                self._hidden_logged = True
                self._append_log("已最小化到系统托盘继续运行，双击托盘图标可重新打开窗口。")
        else:
            self._quit()

    def _quit(self):
        self._cancel_auto_exit()
        try:
            if self.tray is not None:
                self.tray.stop()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass


def _enable_dpi_awareness():
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    _enable_dpi_awareness()
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
