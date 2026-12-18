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
import winreg
from datetime import datetime
from tkinter import messagebox, scrolledtext, ttk

import portal
import security

APP_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(APP_DIR, "config.json")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_NAME = "CampusNetAutoLogin"

DEFAULTS = {
    "username": "",
    "password_enc": "",
    "mode": "auto",
    "portal_url": "",
    "custom_curl": "",
    "service": "",
    "last_service": "",
    "auto_on_start": True,
    "periodic_enabled": False,
    "interval_min": 10,
    "autostart": False,
    "last_portal": "",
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
    except Exception:
        pass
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

        root.title("校园网自动登录")
        root.geometry("700x700")
        root.minsize(640, 620)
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
        root.after(600, self._on_startup)
        root.after(1000, self._tick)
        self._append_log("程序已就绪。账号密码仅保存在本机（密码经 Windows 加密存储）。")

    # ---------- 界面 ----------
    def _build_ui(self):
        main = ttk.Frame(self.root, padding=12)
        main.pack(fill="both", expand=True)

        st = ttk.LabelFrame(main, text="运行状态", padding=10)
        st.pack(fill="x")
        st.columnconfigure(0, weight=1)
        self.status_label = tk.Label(
            st, text="● 未检测", font=("Microsoft YaHei UI", 12, "bold"), fg="#666666",
        )
        self.status_label.grid(row=0, column=0, sticky="w")
        self.last_var = tk.StringVar(value="上次登录：—")
        ttk.Label(st, textvariable=self.last_var).grid(row=1, column=0, sticky="w", pady=(4, 0))
        btns = ttk.Frame(st)
        btns.grid(row=0, column=1, rowspan=2, sticky="e")
        self.detect_btn = ttk.Button(btns, text="检测网络", command=self._detect_network)
        self.detect_btn.pack(side="left", padx=(0, 8))
        self.login_btn = ttk.Button(btns, text="立即登录", command=self._start_login)
        self.login_btn.pack(side="left")

        acc = ttk.LabelFrame(main, text="账号设置", padding=10)
        acc.pack(fill="x", pady=(10, 0))
        acc.columnconfigure(1, weight=1)
        ttk.Label(acc, text="账号：").grid(row=0, column=0, sticky="w")
        self.user_var = tk.StringVar()
        ttk.Entry(acc, textvariable=self.user_var).grid(row=0, column=1, columnspan=2, sticky="ew")
        ttk.Label(acc, text="密码：").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.pwd_var = tk.StringVar()
        self.pwd_entry = ttk.Entry(acc, textvariable=self.pwd_var, show="●")
        self.pwd_entry.grid(row=1, column=1, sticky="ew", pady=(6, 0))
        self.show_pwd_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            acc, text="显示密码", variable=self.show_pwd_var, command=self._toggle_show_pwd,
        ).grid(row=1, column=2, sticky="w", padx=(8, 0), pady=(6, 0))

        ttk.Label(acc, text="登录方式：").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.mode_var = tk.StringVar(value="auto")
        mf = ttk.Frame(acc)
        mf.grid(row=2, column=1, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Radiobutton(
            mf, text="自动识别门户（推荐）", value="auto", variable=self.mode_var,
            command=self._toggle_custom,
        ).pack(side="left")
        ttk.Radiobutton(
            mf, text="自定义请求（cURL，高级）", value="custom", variable=self.mode_var,
            command=self._toggle_custom,
        ).pack(side="left", padx=(16, 0))

        self.mode_container = ttk.Frame(acc)
        self.mode_container.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(8, 0))

        self.auto_frame = ttk.Frame(self.mode_container)
        self.auto_frame.columnconfigure(1, weight=1)
        ttk.Label(self.auto_frame, text="门户地址（可选）：").grid(row=0, column=0, sticky="w")
        self.portal_var = tk.StringVar()
        ttk.Entry(self.auto_frame, textvariable=self.portal_var).grid(row=0, column=1, sticky="ew")
        ttk.Label(self.auto_frame, text="登录方式：").grid(row=1, column=0, sticky="nw", pady=(8, 0))
        self.service_var = tk.StringVar(value="")
        sf = ttk.Frame(self.auto_frame)
        sf.grid(row=1, column=1, sticky="w", pady=(8, 0))
        self.service_buttons = {}
        for idx, (name, code) in enumerate(SERVICE_OPTIONS):
            rb = tk.Radiobutton(
                sf, text=name, value=code, variable=self.service_var, indicatoron=False,
                font=("Microsoft YaHei UI", 10), padx=10, pady=4, bd=1, relief="raised",
                offrelief="raised", selectcolor="#cfe3ff", cursor="hand2",
            )
            rb.pack(side="left", padx=(0, 6))
            self.service_buttons[code] = rb
        ttk.Label(
            self.auto_frame,
            text="门户地址留空即自动探测；一般保持“自动识别（推荐）”即可，若自动识别失败可点选对应的运营商。",
            foreground="#777777",
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))

        self.custom_frame = ttk.Frame(self.mode_container)
        hint = (
            "使用方法：先在浏览器里手动登录校园网一次 → 按 F12 打开开发者工具 → “网络(Network)” → "
            "勾选“保留日志” → 等掉线后重新登录 → 找到提交账号密码的那条请求 → 右键 → 复制 → "
            "“复制为 cURL (bash)” → 粘贴到下面。\n"
            "请把请求中的真实账号、密码分别替换为 {username} 和 {password}（也可点下方按钮自动替换）。"
        )
        ttk.Label(
            self.custom_frame, text=hint, foreground="#555555", wraplength=620, justify="left",
        ).pack(anchor="w")
        txt_wrap = ttk.Frame(self.custom_frame)
        txt_wrap.pack(fill="x", pady=(6, 0))
        self.curl_text = tk.Text(txt_wrap, height=7, wrap="char", font=("Consolas", 9))
        sb = ttk.Scrollbar(txt_wrap, orient="vertical", command=self.curl_text.yview)
        self.curl_text.configure(yscrollcommand=sb.set)
        self.curl_text.pack(side="left", fill="x", expand=True)
        sb.pack(side="right", fill="y")
        ttk.Button(
            self.custom_frame, text="把账号密码自动替换为占位符", command=self._to_placeholders,
        ).pack(anchor="w", pady=(6, 0))

        trig = ttk.LabelFrame(main, text="触发方式", padding=10)
        trig.pack(fill="x", pady=(10, 0))
        self.auto_start_var = tk.BooleanVar()
        ttk.Checkbutton(
            trig, text="程序启动时自动检测并登录", variable=self.auto_start_var,
        ).pack(anchor="w")
        row = ttk.Frame(trig)
        row.pack(anchor="w", pady=(4, 0))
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

        lf = ttk.LabelFrame(main, text="运行日志", padding=10)
        lf.pack(fill="both", expand=True, pady=(10, 0))
        self.log_text = scrolledtext.ScrolledText(
            lf, height=10, state="disabled", wrap="word", font=("Consolas", 9),
        )
        self.log_text.pack(fill="both", expand=True)
        ttk.Label(
            main,
            text="关闭窗口会最小化到右下角系统托盘继续运行；右键托盘图标可“立即登录”或“退出程序”。",
            foreground="#777777",
        ).pack(anchor="w", pady=(6, 0))

    def _load_into_ui(self):
        cfg = self.cfg
        self.user_var.set(cfg.get("username", ""))
        self.pwd_var.set(self.password)
        self.mode_var.set(cfg.get("mode", "auto"))
        self.portal_var.set(cfg.get("portal_url", ""))
        self.service_var.set((cfg.get("service") or "").strip())
        self.curl_text.insert("1.0", cfg.get("custom_curl", ""))
        self.auto_start_var.set(bool(cfg.get("auto_on_start", True)))
        self.periodic_var.set(bool(cfg.get("periodic_enabled", False)))
        self.interval_var.set(str(cfg.get("interval_min", 10)))
        self.autostart_var.set(bool(cfg.get("autostart", False)))
        self._toggle_custom()

    def _toggle_custom(self):
        self.auto_frame.pack_forget()
        self.custom_frame.pack_forget()
        if self.mode_var.get() == "custom":
            self.custom_frame.pack(fill="x")
        else:
            self.auto_frame.pack(fill="x")

    def _toggle_show_pwd(self):
        self.pwd_entry.configure(show="" if self.show_pwd_var.get() else "●")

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

    # ---------- 事件泵（后台线程 -> 界面） ----------
    def _pump(self):
        try:
            while True:
                kind, payload = self.ui_q.get_nowait()
                if kind == "log":
                    self._append_log(payload)
                elif kind == "result":
                    self._on_login_result(payload)
                elif kind == "netcheck":
                    self._on_netcheck(payload)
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

    def _on_tray_action(self, act):
        if act == "show":
            self._show_window()
        elif act == "login":
            self._start_login(interactive=False)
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

    def _on_startup(self):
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

        cfg["username"] = user
        cfg["mode"] = mode
        cfg["portal_url"] = self.portal_var.get().strip()
        cfg["service"] = self.service_var.get()
        cfg["custom_curl"] = curl
        cfg["auto_on_start"] = bool(self.auto_start_var.get())
        cfg["periodic_enabled"] = bool(self.periodic_var.get())
        cfg["interval_min"] = interval

        if pwd:
            enc = security.protect(pwd)
            if enc:
                cfg["password_enc"] = enc
                self.password = pwd
            else:
                cfg["password_enc"] = ""
                self._append_log("警告：密码加密保存失败，密码未写入配置文件")
        else:
            cfg["password_enc"] = ""
            self.password = ""

        save_config(cfg)
        self._append_log("设置已保存（配置文件：%s）" % CONFIG_PATH)

    # ---------- 托盘与关闭 ----------
    def _start_tray(self):
        try:
            from tray import TrayIcon
            self.tray = TrayIcon(
                "校园网自动登录：双击打开主窗口", lambda act: self.ui_q.put(("tray", act)),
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
        try:
            if self.tray is not None:
                self.tray.stop()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
