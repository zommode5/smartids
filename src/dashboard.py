import base64, os, random, hashlib, hmac, html, io, ipaddress, json, re, secrets, smtplib
import subprocess, sys, time, urllib.parse, urllib.request, wave
from datetime import datetime
from email.message import EmailMessage

import shutil, threading
from pathlib import Path
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from alerts import log_alert
from config import BASE_DIR, MODELS_DIR

LOG = BASE_DIR / "logs" / "alerts.csv"
ACCOUNTS = BASE_DIR / "accounts.json"
SETTINGS = BASE_DIR / "settings.json"
BLOCKED = BASE_DIR / "blocked.json"
SOUND = BASE_DIR / "alarm_sound"
# name, color, danger level
ATTACKS = {"DDoS": ("حجب خدمة موزع", "#8b5cf6", 95), "DoS": ("حجب خدمة", "#3b82f6", 85),
           "Botnet": ("شبكة روبوتات", "#f59e0b", 90), "WebAttack": ("هجوم ويب", "#f97316", 80),
           "BruteForce": ("تخمين كلمة المرور", "#ef4444", 65), "PortScan": ("فحص المنافذ", "#14b8a6", 35),
           "Unknown anomaly": ("سلوك شاذ", "#84cc16", 50), "File deleted": ("حذف ملف", "#e11d48", 80),
           "File modified": ("تعديل ملف", "#be123c", 80), "New file": ("ملف جديد", "#64748b", 40)}
# simulated sources (documentation-only addresses)
SOURCES = [("192.0.2.10", "الولايات المتحدة", 38, -97), ("192.0.2.77", "الصين", 35, 104),
           ("198.51.100.5", "ألمانيا", 51, 10), ("198.51.100.90", "بريطانيا", 54, -2),
           ("203.0.113.8", "البرازيل", -10, -52), ("203.0.113.200", "الهند", 22, 79)]
DEFAULTS = {"owner": "Abdullah Sabeh", "sound": True, "volume": 70, "danger": 75, "confidence": 60,
            "refresh": 1, "firewall": False, "telegram": False, "token": "", "chat": "",
            "ntfy": False, "ntfy_topic": "", "email": False, "sender": "", "app_password": "", "receiver": "",
            "rules": {a: {"on": a in ("DDoS", "DoS", "BruteForce"), "limit": 5} for a in list(ATTACKS)[:6]}}


DEMO = os.environ.get("SMARTIDS_DEMO") == "1"  # public showcase mode (set by the Dockerfile)


def load(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


cfg = {**DEFAULTS, **load(SETTINGS, {})}
if not cfg.get("fast"):
    cfg.update(refresh=1, fast=True)
    save(SETTINGS, cfg)
if cfg["owner"] == "Abdullah Sabeeh":
    cfg["owner"] = "Abdullah Sabeh"
BASE_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Tajawal:wght@400;500;700;900&display=swap');
.stApp h1,.stApp h2,.stApp h3,.stApp p,.stApp label,.kpi,.banner {font-family:'Tajawal',sans-serif; direction:rtl; text-align:right;}
.stButton button,.stFormSubmitButton button,.stDownloadButton button {background:linear-gradient(#3b82f6,#1d4ed8); border:0; border-radius:10px;
 box-shadow:0 5px 0 #1e3a8a,0 8px 14px #1d4ed833; transition:all .12s;}
.stButton button p,.stFormSubmitButton button p,.stDownloadButton button p {color:#fff; font-weight:700;}
.stButton button:hover,.stFormSubmitButton button:hover,.stDownloadButton button:hover {transform:translateY(-2px); box-shadow:0 7px 0 #1e3a8a,0 12px 18px #1d4ed855;}
.stButton button:active,.stFormSubmitButton button:active,.stDownloadButton button:active {transform:translateY(5px); box-shadow:0 0 0 #1e3a8a;}
[data-stale="true"], .element-container {opacity:1 !important; transition:none !important;}
[data-testid="stAudio"] {position:fixed; width:1px; height:1px; opacity:0; overflow:hidden; pointer-events:none;}
@media (prefers-reduced-motion: reduce) {* {animation:none !important; transition:none !important;}}
"""

APP_CSS = """
.stApp {background:radial-gradient(ellipse at 50% -10%,#0d2150 0%,#060d22 45%,#02050d 100%) !important; color:#e2e8f0;}
.stApp::before {content:""; position:fixed; inset:0; z-index:0; pointer-events:none;
 background:radial-gradient(circle at 15% 20%,#1d4ed833,transparent 35%),radial-gradient(circle at 85% 75%,#0ea5e926,transparent 35%);}
[data-testid="stAppViewContainer"] {flex-direction:row-reverse;}
[data-testid="stAppViewContainer"]::before {content:""; position:fixed; inset:0; z-index:0; pointer-events:none;
 background-image:linear-gradient(#3b82f614 1px,transparent 1px),linear-gradient(90deg,#3b82f614 1px,transparent 1px); background-size:56px 56px;
 -webkit-mask:radial-gradient(ellipse at center,#000 0,transparent 80%); mask:radial-gradient(ellipse at center,#000 0,transparent 80%);}
[data-testid="stMain"], .block-container {position:relative; z-index:2;}
.block-container {padding-top:2.4rem !important;}
[data-testid="stHeader"] {background:transparent !important;}
[data-testid="stAppDeployButton"] {display:none;}
[data-testid="stElementContainer"]:has([data-testid="stHtml"]), [data-testid="stElementContainer"]:has(iframe[height="0"]) {position:absolute; height:0; margin:0; overflow:hidden;}
[data-testid="stSidebar"] [data-testid="stRadioGroup"] {width:100%;}
.stApp h1,.stApp h2,.stApp h3,.stApp h4,.stApp p,.stApp li,.stApp label,[data-testid="stMarkdownContainer"],[data-testid="stWidgetLabel"] p {color:#e2e8f0;}
.stApp h2 {border-right:4px solid #3b82f6; padding-right:12px; font-weight:900;}
[data-testid="stCaptionContainer"] p, [data-testid="stCaptionContainer"] {color:#7c8db5 !important;}

[data-testid="stSidebar"] {background:linear-gradient(180deg,#081230 0%,#030712 100%) !important; border-right:0; border-left:1px solid #1e3a8a66;}
.sbrand {text-align:center; padding:6px 0 14px; margin-bottom:12px; border-bottom:1px solid #1e3a8a55;}
.sbrand img {width:88px; height:88px; filter:drop-shadow(0 6px 18px #2563eb88);}
.sbrand b {display:block; font-size:1.55rem; font-weight:900; letter-spacing:1px; font-family:'Tajawal',sans-serif;
 background:linear-gradient(90deg,#e0f2fe,#38bdf8,#818cf8); -webkit-background-clip:text; background-clip:text; color:transparent;}
.sbrand em {font-style:normal; font-family:Consolas,monospace; font-size:.68rem; letter-spacing:2.5px; color:#38bdf8;}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"] {width:100% !important; display:flex; box-sizing:border-box; background:linear-gradient(160deg,#0f1a3a,#081028);
 border:1px solid #1e3a8a77; border-radius:12px; padding:12px 14px; margin-bottom:10px; cursor:pointer;
 box-shadow:0 4px 0 #040a1c,0 8px 16px #0006; transition:transform .18s cubic-bezier(.2,.8,.2,1),box-shadow .18s,border-color .2s; will-change:transform;}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"]:hover {transform:translateY(-5px); border-color:#3b82f6;
 box-shadow:0 9px 0 #040a1c,0 16px 28px #1d4ed844;}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"]:has(input:checked) {background:linear-gradient(#3b82f6,#1d4ed8);
 border-color:#7dd3fc; box-shadow:0 4px 0 #1e3a8a,0 10px 26px #1d4ed888;}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"] p {color:#cbd5e1; font-weight:700;}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"]:has(input:checked) p {color:#fff;}
[data-testid="stSidebar"] [data-testid="stRadio"] label[data-testid="stRadioOption"] > div > div:first-child {display:none;}
[data-testid="stSidebar"] [data-testid="stRadio"] [data-testid="stWidgetLabel"] {display:none;}
.st-key-newlog button {background:#0b1a40; border:1px solid #3b82f6; box-shadow:0 5px 0 #0a1f55;}
.st-key-newlog button p {color:#93c5fd;}
.st-key-logout button {background:#2a0b12; border:1px solid #ef4444; box-shadow:0 5px 0 #4c0f1a;}
.st-key-logout button p {color:#fca5a5;}

[data-testid="stVerticalBlockBorderWrapper"] {background:linear-gradient(160deg,#0f1a3aaa,#060d22cc) !important; border:1px solid #1e3a8a77 !important;
 border-radius:16px !important; box-shadow:0 10px 30px #0005;}
[data-testid="stForm"] {background:#0b1226aa !important; border:1px solid #1e3a8a66 !important; border-radius:16px !important;}
[data-testid="stExpander"] details {background:#0b122699 !important; border:1px solid #1e3a8a66 !important; border-radius:12px !important;}
[data-testid="stDataFrame"] {border:1px solid #1e3a8a66; border-radius:12px; overflow:hidden;}
[data-testid="stAlert"] {border-radius:12px;}
[data-testid="stTextInputRootElement"], [data-testid="stNumberInputContainer"] {border:1px solid #1e3a8a !important; border-radius:10px !important;}
[data-testid="stTextInputRootElement"]:focus-within {border-color:#38bdf8 !important; box-shadow:0 0 0 3px #38bdf82e;}
[data-testid="stTextInputRootElement"] input:-webkit-autofill {-webkit-box-shadow:0 0 0 1000px #0b1226 inset !important; -webkit-text-fill-color:#e2e8f0 !important; transition:background-color 9999s ease-in-out 0s;}
[data-testid="stTabs"] [role="tab"] {font-family:'Tajawal',sans-serif; font-weight:700;}

.topbar {display:flex; justify-content:space-between; align-items:center; direction:rtl; gap:10px; flex-wrap:wrap;
 padding:9px 16px; margin-bottom:14px; border:1px solid #1e3a8a66; border-radius:14px;
 background:linear-gradient(90deg,#0f1a3acc,#060d22cc); font-family:'Tajawal',sans-serif;}
.topbar .tb-name {font-weight:900; letter-spacing:1px; color:#e0f2fe;}
.topbar .tb-name em {font-style:normal; font-family:Consolas,monospace; font-size:.72rem; letter-spacing:2px; color:#38bdf8; margin:0 12px;}
.topbar .tb {display:flex; gap:8px; flex-wrap:wrap;}
.topbar .tb span {font-size:.78rem; color:#bfdbfe; background:#1d4ed81f; border:1px solid #3b82f655; padding:3px 12px; border-radius:99px;}
.topbar .tb .live {color:#86efac; background:#16a34a1f; border-color:#22c55e66;}
.topbar .tb .live i {display:inline-block; width:7px; height:7px; border-radius:50%; background:#22c55e; margin-left:6px; box-shadow:0 0 8px #22c55e; animation:blink2 1.4s infinite;}
@keyframes blink2 {50% {opacity:.25;}}

.kpi {position:relative; overflow:hidden; background:linear-gradient(160deg,#0f1a3acc,#060d22dd); border:1px solid #1e3a8a77; border-radius:16px;
 padding:14px 20px; margin-bottom:10px; color:#94a3b8; box-shadow:0 10px 30px #0005; transition:transform .25s,box-shadow .25s;}
.kpi::before {content:""; position:absolute; top:0; left:0; right:0; height:2px; background:linear-gradient(90deg,transparent,var(--c),transparent);}
.kpi b {display:block; font-size:2.2rem; color:var(--c); text-shadow:0 0 22px var(--c);}
.kpi small {display:block; color:#7c8db5;}
.kpi:hover {transform:translateY(-4px); box-shadow:0 14px 34px #0008,0 0 28px color-mix(in srgb,var(--c) 28%,transparent);}
.banner {padding:13px 20px; border-radius:14px; border:1px solid var(--c); color:var(--c); font-weight:700; margin-bottom:12px;
 background:color-mix(in srgb,var(--c) 13%,#050b1a); box-shadow:0 0 26px color-mix(in srgb,var(--c) 18%,transparent);}
.threat {display:flex; align-items:center; gap:18px; direction:ltr; margin:6px 0;}
.tnum {font-size:3.2rem; font-weight:900; color:var(--c); line-height:1; text-shadow:0 0 24px var(--c);}
.tnum small {font-size:1rem; color:#64748b; text-shadow:none;}
.chip {background:var(--c); color:#fff; padding:4px 16px; border-radius:99px; font-weight:700; direction:rtl; box-shadow:0 0 16px var(--c);}
.tl {flex:1; height:62px; display:flex; align-items:flex-end; gap:6px;}
.tl i {width:100%; border-radius:4px; transition:all .5s;}
.crit .tnum {animation:blink 1s infinite;} @keyframes blink {50% {opacity:.45;}}
"""

THEME_FILE = BASE_DIR / ".streamlit" / "config.toml"
THEME = ('[theme]\nbase = "dark"\nprimaryColor = "#3b82f6"\nbackgroundColor = "#050b1a"\n'
         'secondaryBackgroundColor = "#0b1226"\ntextColor = "#e2e8f0"\nfont = "sans serif"\n')


def ensure_theme():
    try:
        if not THEME_FILE.exists():
            THEME_FILE.parent.mkdir(exist_ok=True)
            THEME_FILE.write_text(THEME, encoding="utf-8")
            return True
    except OSError:
        pass
    return False


def dark(fig):
    fig.update_layout(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font={"color": "#cbd5e1", "family": "Tajawal, Segoe UI, sans-serif"})
    fig.update_xaxes(gridcolor="#1e3a8a55", zerolinecolor="#1e3a8a55", linecolor="#1e3a8a88")
    fig.update_yaxes(gridcolor="#1e3a8a55", zerolinecolor="#1e3a8a55", linecolor="#1e3a8a88")
    return fig


def side_brand():
    st.markdown(f'<div class="sbrand"><img src="data:image/svg+xml;base64,{logo_svg()}" alt=""/><b>SmartIDS</b>'
                f'<em>BY {html.escape(cfg["owner"]).upper()}</em></div>', unsafe_allow_html=True)


def topbar():
    user = load(ACCOUNTS, {}).get(st.session_state.user, {})
    role = "ضيف متفرج" if st.session_state.user == GUEST else "مدير" if user.get("role") == "admin" else "مستخدم"
    st.markdown(f'<div class="topbar"><div class="tb-name">SmartIDS<em>BY {html.escape(cfg["owner"]).upper()}</em></div>'
                f'<div class="tb"><span class="live"><i></i>النظام متصل</span>'
                f'<span>👤 {html.escape(st.session_state.user)} · {role}</span>' + ('<span>عرض تجريبي</span>' if DEMO else '') + '</div></div>', unsafe_allow_html=True)


st.set_page_config(page_title="SmartIDS", page_icon="🛡️", layout="wide")
if ensure_theme():
    st.session_state.theme_new = True
st.markdown("<style>" + BASE_CSS + "</style>", unsafe_allow_html=True)


def hashed(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


PERMS = {"firewall": "إدارة الحظر والجدار الناري", "simulate": "تشغيل المحاكاة والسجلات", "settings": "تغيير الإعدادات",
         "files": "إدارة كل حماية الملفات", "add_files": "إضافة ملفات للحماية فقط", "notify": "استقبال الإشعارات على هاتفه"}
GUEST = "guest"  # spectator: has no account and can never change anything
REG_PERMS = ["add_files", "notify"]  # what a self-registered account gets; the admin decides the rest


def can(permission):
    if st.session_state.get("user") == GUEST:
        return False
    user = load(ACCOUNTS, {}).get(st.session_state.get("user"), {})
    return user.get("role") == "admin" or permission in user.get("perms", [])


def strong(password):
    return len(password) >= 8 and all(re.search(p, password) for p in ("[A-Z]", r"\d", r"[^A-Za-z0-9\s]"))


def add_user(name, password, role, perms=None):
    users = load(ACCOUNTS, {})
    rules = [len(password) >= 8, re.search("[A-Z]", password), re.search(r"\d", password),
             re.search(r"[^A-Za-z0-9\s]", password)]
    if not name or name in users or name.lower() == GUEST:
        st.error("اسم المستخدم فارغ أو مستعمل.")
    elif not all(rules):
        st.error("كلمة المرور: 8 خانات على الأقل، وحرف كبير، ورقم، ورمز مثل $ أو #.")
    else:
        salt = secrets.token_hex(16)
        users[name] = {"salt": salt, "hash": hashed(password, salt), "role": role, "perms": perms or []}
        save(ACCOUNTS, users)
        return True
    return False


def art(kind):
    """original animated 3D-style icons"""
    shapes = {
        "shield": '<path d="M60 12 L102 28 V62 C102 90 82 106 60 114 C38 106 18 90 18 62 V28Z" fill="url(#g)"/>'
                  '<path d="M42 62 L55 76 L80 48" fill="none" stroke="#fff" stroke-width="9" stroke-linecap="round"/>',
        "lock": '<path d="M38 56 V40 a22 22 0 0 1 44 0 V56" fill="none" stroke="#94a3b8" stroke-width="10"/>'
                '<rect x="24" y="54" width="72" height="56" rx="12" fill="url(#g)"/>'
                '<circle cx="60" cy="78" r="8" fill="#fff"/><rect x="56" y="80" width="8" height="18" fill="#fff"/>',
        "hacker": '<path d="M60 14 C32 14 30 50 34 66 L22 96 H98 L86 66 C90 50 88 14 60 14Z" fill="url(#r)"/>'
                  '<ellipse cx="60" cy="50" rx="18" ry="21" fill="#020617"/>'
                  '<path d="M49 47 h8 M63 47 h8" stroke="#22d3ee" stroke-width="4"/>'
                  '<rect x="30" y="82" width="60" height="30" rx="4" fill="#1e293b"/><circle cx="60" cy="97" r="5" fill="#22d3ee"/>',
    }
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 140" width="130">
<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#5eead4"/><stop offset="1" stop-color="#0f766e"/></linearGradient>
<linearGradient id="r" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#fb7185"/><stop offset="1" stop-color="#7f1d1d"/></linearGradient></defs>
<ellipse cx="60" cy="130" rx="34" ry="6" fill="#0002"/>
<g>{shapes[kind]}<animateTransform attributeName="transform" type="translate" values="0 0;0 -7;0 0" dur="3s" repeatCount="indefinite"/></g></svg>"""


def show_art():
    for column, kind in zip(st.columns(3), ("hacker", "shield", "lock")):
        column.image(art(kind), width=130)


def about():
    st.markdown("""
### ما هو SmartIDS؟
نظام لكشف التسلل، يصنّف سجلات الهجمات بخوارزمية Random Forest، ويرصد السلوك الشاذ بخوارزمية Isolation Forest، ويحمي ملفات مجلد محدد.

### طريقة الاستخدام
1. اضغط **تشغيل محاكاة الهجمات** وتابع صفحة المراقبة.
2. راجع **تحليل الهجمات** و**السجل والتقارير**.
3. أضف العناوين المشبوهة من **الجدار الناري والحظر**.

### نصائح للحماية
- استخدم كلمة مرور قوية ومختلفة لكل حساب، وفعّل التحقق بخطوتين.
- حدّث النظام والبرامج باستمرار.
- لا تفتح المرفقات والروابط المجهولة.
- احتفظ بنسخة احتياطية خارج الجهاز.

### حدود النظام
هو مشروع دراسي يُكمّل الجدار الناري ومضاد الفيروسات ولا يغني عنهما. ومصادر الهجمات في الخريطة محاكاة.
""")
    st.caption("by Abdullah Sabeh")


LOGIN_CSS = """
@property --a {syntax:'<angle>'; initial-value:0deg; inherits:false;}
.stApp {background:radial-gradient(ellipse at 50% 0%,#0b1d44 0%,#050b1a 55%,#02050d 100%) !important;}
[data-testid="stHeader"] {background:transparent !important;}
[data-testid="stToolbar"] {opacity:.35;}
[data-testid="stMain"], .block-container {position:relative; z-index:2;}
.block-container {padding-top:4vh !important; padding-bottom:3vh !important;}
.stApp::before {content:""; position:fixed; inset:-40%; z-index:0; pointer-events:none;
 background:radial-gradient(circle at 25% 30%,#1d4ed855,transparent 38%),radial-gradient(circle at 75% 70%,#0ea5e940,transparent 38%),
 radial-gradient(circle at 80% 15%,#7c3aed30,transparent 30%); animation:drift 20s ease-in-out infinite alternate;}
.stApp::after {content:""; position:fixed; left:50%; top:46%; width:150vmax; height:150vmax; margin:-75vmax 0 0 -75vmax; z-index:0;
 pointer-events:none; border-radius:50%; background:conic-gradient(from 0deg,transparent 0 292deg,#1d4ed814 335deg,#38bdf830 360deg);
 -webkit-mask:radial-gradient(circle,#000 0,transparent 40%); mask:radial-gradient(circle,#000 0,transparent 40%); animation:sweep 10s linear infinite;}
[data-testid="stAppViewContainer"]::before {content:""; position:fixed; inset:0; z-index:0; pointer-events:none;
 background-image:linear-gradient(#3b82f61c 1px,transparent 1px),linear-gradient(90deg,#3b82f61c 1px,transparent 1px);
 background-size:56px 56px; -webkit-mask:radial-gradient(ellipse at center,#000 5%,transparent 72%);
 mask:radial-gradient(ellipse at center,#000 5%,transparent 72%); animation:grid 7s linear infinite;}
[data-testid="stMain"]::before {content:""; position:fixed; left:0; top:0; width:2px; height:2px; z-index:1; pointer-events:none;
 border-radius:50%; box-shadow:__STARS__; animation:rise 55s linear infinite;}
@keyframes drift {to {transform:translate(6%,4%) scale(1.12);}}
@keyframes sweep {to {transform:rotate(360deg);}}
@keyframes grid {to {background-position:0 56px,56px 0;}}
@keyframes rise {to {transform:translateY(-100vh);}}
@keyframes spin {to {--a:360deg;}}
@keyframes shine {to {background-position:200% 0;}}
@keyframes blink2 {50% {opacity:.25;}}
@keyframes shake {10%,90% {transform:translateX(-2px);} 20%,80% {transform:translateX(5px);}
 30%,50%,70% {transform:translateX(-9px);} 40%,60% {transform:translateX(9px);}}
@keyframes enter {from {opacity:0; transform:translateY(26px) scale(.97);} to {opacity:1; transform:none;}}

.st-key-loginbox {position:relative; background:linear-gradient(160deg,#0f1a3acc,#030712d9); -webkit-backdrop-filter:blur(18px);
 backdrop-filter:blur(18px); border:1px solid #1e3a8a88; border-radius:24px; padding:26px 30px 22px !important;
 box-shadow:0 30px 90px #000b,0 0 90px #1d4ed82e,inset 0 1px 0 #ffffff12; animation:enter .8s cubic-bezier(.2,.8,.2,1) both;}
.st-key-loginbox::before {content:""; position:absolute; inset:0; border-radius:24px; padding:1.6px; pointer-events:none;
 background:conic-gradient(from var(--a),transparent 0 62%,#38bdf8 80%,#3b82f6 90%,transparent); animation:spin 6s linear infinite;
 -webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0); -webkit-mask-composite:xor;
 mask:linear-gradient(#000 0 0) content-box exclude,linear-gradient(#000 0 0);}
.st-key-loginbox, .st-key-loginbox p, .st-key-loginbox label, .st-key-loginbox li, .st-key-loginbox span {font-family:'Tajawal',sans-serif;}

.hero {text-align:center; direction:rtl;}
.hero .logo {width:150px; height:150px; display:block; margin:-4px auto 0; filter:drop-shadow(0 8px 26px #2563eb88);}
.hero .brand {font-size:2.7rem; font-weight:900; letter-spacing:2px; line-height:1.15; font-family:'Tajawal',sans-serif;
 background:linear-gradient(90deg,#e0f2fe,#38bdf8,#818cf8,#e0f2fe); background-size:200% 100%; -webkit-background-clip:text;
 background-clip:text; color:transparent; animation:shine 5s linear infinite;}
.hero .tag {color:#94a3b8; font-size:.95rem; margin-top:2px;}
.hero .by {color:#38bdf8; font-family:Consolas,monospace; font-size:.82rem; letter-spacing:3px; margin:8px 0 12px; direction:ltr;}
.chips {display:flex; flex-wrap:wrap; gap:7px; justify-content:center; direction:rtl;}
.chips span {font-size:.72rem; color:#bfdbfe; background:#1d4ed81f; border:1px solid #3b82f655; padding:3px 11px; border-radius:99px;}
.chips .live {color:#86efac; background:#16a34a1f; border-color:#22c55e66;}
.chips .live i {display:inline-block; width:7px; height:7px; border-radius:50%; background:#22c55e; margin-left:6px;
 box-shadow:0 0 8px #22c55e; animation:blink2 1.4s infinite;}
.ttl {margin:18px 0 4px; direction:rtl; text-align:right; border-top:1px solid #1e3a8a66; padding-top:16px;}
.ttl b {display:block; color:#f1f5f9; font-size:1.25rem; font-family:'Tajawal',sans-serif;}
.ttl small {color:#7c8db5; font-size:.85rem;}

.st-key-loginbox [data-testid="stForm"] {background:transparent !important; border:0 !important; padding:0 !important;}
.st-key-loginbox label p {color:#93c5fd !important; font-weight:700; direction:rtl; text-align:right; font-family:'Tajawal',sans-serif;}
.st-key-loginbox [data-baseweb="input"], .st-key-loginbox [data-baseweb="base-input"], .st-key-loginbox [data-testid="stTextInputRootElement"] {background:#08112b !important; border-radius:12px !important;}
.st-key-loginbox [data-testid="stTextInputRootElement"] {border:1px solid #1e3a8a !important; transition:border-color .2s,box-shadow .2s,transform .2s;}
.st-key-loginbox [data-testid="stTextInputRootElement"]:hover {border-color:#3b82f6 !important;}
.st-key-loginbox [data-testid="stTextInputRootElement"]:focus-within {border-color:#38bdf8 !important; transform:translateY(-1px);
 box-shadow:0 0 0 3px #38bdf82e,0 0 26px #38bdf833 !important;}
.st-key-loginbox input {color:#e2e8f0 !important; -webkit-text-fill-color:#e2e8f0 !important; caret-color:#38bdf8; direction:ltr; height:44px;}
.st-key-loginbox input, .st-key-loginbox input:focus {background:transparent !important; color-scheme:dark;}
.st-key-loginbox [data-testid="stTextInputRootElement"]:focus-within {background:#08112b !important;}
.st-key-loginbox input:-webkit-autofill, .st-key-loginbox input:-webkit-autofill:hover, .st-key-loginbox input:-webkit-autofill:focus,
.st-key-loginbox input:-webkit-autofill:active {-webkit-box-shadow:0 0 0 1000px #08112b inset !important; box-shadow:0 0 0 1000px #08112b inset !important;
 -webkit-text-fill-color:#e2e8f0 !important; caret-color:#38bdf8; border-radius:12px; transition:background-color 9999s ease-in-out 0s;}
.st-key-loginbox input::placeholder {color:#475a85 !important; -webkit-text-fill-color:#475a85 !important; direction:rtl;}
.st-key-loginbox [data-testid="stTextInputRootElement"] button {background:transparent !important; box-shadow:none !important; border:0 !important;}
.st-key-loginbox [data-testid="stTextInputRootElement"] svg {fill:#7c8db5 !important; color:#7c8db5 !important;}
.st-key-loginbox .stFormSubmitButton button {height:50px; border-radius:14px; position:relative; overflow:hidden; margin-top:6px;
 box-shadow:0 5px 0 #1e3a8a,0 10px 34px #3b82f688 !important;}
.st-key-loginbox .stFormSubmitButton button p {font-size:1.08rem; letter-spacing:.4px;}
.st-key-loginbox .stFormSubmitButton button::after {content:""; position:absolute; top:0; left:-60%; width:40%; height:100%;
 background:linear-gradient(100deg,transparent,#ffffff55,transparent); transform:skewX(-20deg); animation:glide 3.2s ease-in-out infinite;}
@keyframes glide {0% {left:-60%;} 55%,100% {left:130%;}}
.st-key-loginbox .stFormSubmitButton button:active {box-shadow:0 0 0 #1e3a8a !important;}

.st-key-loginbox [data-testid="stExpander"] {margin-top:14px;}
.st-key-loginbox [data-testid="stExpander"], .st-key-loginbox [data-testid="stExpander"] details {background:#0b122688 !important; border:1px solid #1e3a8a77 !important; border-radius:12px !important;}
.st-key-loginbox [data-testid="stExpander"] summary {background:transparent !important; border-bottom:0 !important;}
.st-key-loginbox [data-testid="stExpander"] summary, .st-key-loginbox [data-testid="stExpander"] summary p {color:#93c5fd !important; direction:rtl;}
.st-key-loginbox [data-testid="stExpander"] svg {fill:#93c5fd !important; color:#93c5fd !important;}
.st-key-loginbox [data-testid="stExpander"] [data-testid="stMarkdownContainer"] p, .st-key-loginbox [data-testid="stExpander"] li {color:#cbd5e1 !important;}
.st-key-loginbox [data-testid="stExpander"] h3 {color:#7dd3fc !important; font-size:1.05rem;}
.st-key-loginbox [data-testid="stExpander"] strong {color:#e0f2fe;}
.st-key-loginbox [data-testid="stCaptionContainer"] {color:#64748b !important;}
.st-key-loginbox [data-testid="stAlert"] {background:#3b0a0a99 !important; border:1px solid #ef444477; border-radius:12px;}
.st-key-loginbox [data-testid="stAlert"] p {color:#fecaca !important;}

.note {direction:rtl; text-align:right; padding:10px 14px; border-radius:12px; margin:10px 0 2px; font-size:.92rem;
 font-family:'Tajawal',sans-serif; animation:enter .35s both;}
.note.err {background:#3b0a0a99; color:#fecaca; border:1px solid #ef444477;}
.note.warn {background:#3a2a0699; color:#fde68a; border:1px solid #f59e0b77;}
.note.good {background:#052e1699; color:#bbf7d0; border:1px solid #22c55e77;}
.rules {display:flex; flex-wrap:wrap; gap:6px 14px; direction:rtl; margin:2px 0 6px; font-size:.82rem; color:#7c8db5;}
.rules span::before {content:"○ ";}
.rules span.ok {color:#4ade80;} .rules span.ok::before {content:"✔ ";}
.bar {height:5px; background:#0b1a40; border-radius:9px; overflow:hidden; margin-bottom:8px;}
.bar i {display:block; height:100%; width:0; background:#ef4444; transition:width .25s,background .25s; border-radius:9px;}
.st-key-guest button {background:#0b1a40; border:1px solid #3b82f6; box-shadow:0 5px 0 #0a1f55 !important; margin-top:4px;}
.st-key-guest button p {color:#93c5fd;}
.st-key-loginbox [data-testid="stTabs"] {margin-top:16px;}
.st-key-loginbox [data-testid="stTabs"] [role="tablist"] {justify-content:center; gap:6px; border-bottom:1px solid #1e3a8a66;}
.st-key-loginbox [role="tab"] {font-family:'Tajawal',sans-serif;}
.st-key-loginbox [role="tab"] p {color:#7c8db5 !important; font-weight:700; font-size:1rem;}
.st-key-loginbox [role="tab"][aria-selected="true"] p {color:#e0f2fe !important;}
.foot {text-align:center; color:#5b6b92; font-size:.76rem; margin-top:14px; direction:rtl; font-family:'Tajawal',sans-serif;}
@media (max-width:640px) {.st-key-loginbox {padding:20px 16px !important;} .hero .brand {font-size:2.1rem;} .hero .logo {width:120px; height:120px;}}
@media (prefers-reduced-motion:reduce) {.stApp::before,.stApp::after,[data-testid="stAppViewContainer"]::before,[data-testid="stMain"]::before,
 .st-key-loginbox,.st-key-loginbox::before,.hero .brand,.stFormSubmitButton button::after {animation:none !important;}}
"""

LOGIN_JS = """<script>
if(!window.__lg){window.__lg=setInterval(function(){
 document.querySelectorAll('.st-key-loginbox input[type="password"]').forEach(function(i){ if(i.__lg) return; i.__lg=1;
  var form=i.closest('[data-testid="stForm"]');
  var caps=function(e){var c=form&&form.querySelector('.capsnote'); if(c&&e.getModifierState) c.style.display=e.getModifierState('CapsLock')?'block':'none';};
  i.addEventListener('keydown',caps); i.addEventListener('keyup',caps);
  var box=form&&form.querySelector('#pwrules'); var first=form&&form.querySelector('input[type="password"]')===i;
  if(box&&first){ var upd=function(){var v=i.value,t={len:v.length>=8,up:/[A-Z]/.test(v),num:/\\d/.test(v),sym:/[^A-Za-z0-9\\s]/.test(v)},n=0;
    box.querySelectorAll('span').forEach(function(s){var ok=t[s.dataset.r]; s.classList.toggle('ok',ok); if(ok) n++;});
    var b=form.querySelector('#pwbar'); if(b){b.style.width=(n*25)+'%'; b.style.background=['#ef4444','#ef4444','#f59e0b','#38bdf8','#22c55e'][n];}};
   i.addEventListener('input',upd); }
 });},300);}
</script>"""


def logo_svg():
    shield = "M80 30 L115 43 V76 C115 100 99 115 80 124 C61 115 45 100 45 76 V43Z"
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 160" width="150" height="150">
<defs><linearGradient id="s" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#7dd3fc"/><stop offset=".55" stop-color="#3b82f6"/><stop offset="1" stop-color="#1e3a8a"/></linearGradient>
<linearGradient id="e" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset="1" stop-color="#fff" stop-opacity=".6"/></linearGradient>
<clipPath id="c"><path d="{shield}"/></clipPath><filter id="b" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="5"/></filter></defs>
<circle cx="80" cy="80" r="38" fill="none" stroke="#38bdf8" stroke-width="2"><animate attributeName="r" values="38;74" dur="3s" repeatCount="indefinite"/><animate attributeName="opacity" values=".8;0" dur="3s" repeatCount="indefinite"/></circle>
<circle cx="80" cy="80" r="38" fill="none" stroke="#38bdf8" stroke-width="2"><animate attributeName="r" values="38;74" dur="3s" begin="1.5s" repeatCount="indefinite"/><animate attributeName="opacity" values=".8;0" dur="3s" begin="1.5s" repeatCount="indefinite"/></circle>
<g><circle cx="80" cy="80" r="68" fill="none" stroke="#3b82f6" stroke-opacity=".6" stroke-width="2" stroke-dasharray="2 9" stroke-linecap="round"/>
<animateTransform attributeName="transform" type="rotate" from="0 80 80" to="360 80 80" dur="26s" repeatCount="indefinite"/></g>
<g><circle cx="80" cy="80" r="58" fill="none" stroke="#38bdf8" stroke-width="2.5" stroke-dasharray="80 285" stroke-linecap="round"/>
<animateTransform attributeName="transform" type="rotate" from="360 80 80" to="0 80 80" dur="7s" repeatCount="indefinite"/></g>
<g><circle cx="80" cy="12" r="4.5" fill="#ef4444"/><circle cx="80" cy="12" r="9" fill="#ef4444" opacity=".35"/>
<animateTransform attributeName="transform" type="rotate" from="0 80 80" to="360 80 80" dur="9s" repeatCount="indefinite"/></g>
<path d="{shield}" fill="#3b82f6" filter="url(#b)" opacity=".7"/>
<path d="{shield}" fill="url(#s)" stroke="#bae6fd" stroke-opacity=".75" stroke-width="2"/>
<path d="M80 30 L115 43 V76 C115 100 99 115 80 124Z" fill="#fff" opacity=".08"/>
<path d="M63 77 L75 89 L98 63" fill="none" stroke="#fff" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/>
<g clip-path="url(#c)"><rect x="40" y="20" width="80" height="16" fill="url(#e)"><animate attributeName="y" values="24;112;24" dur="3.4s" repeatCount="indefinite"/></rect></g></svg>'''
    return base64.b64encode(svg.encode()).decode()


def stars_css():
    rnd = random.Random(7)
    points = []
    for _ in range(46):
        x, y = rnd.randint(1, 99), rnd.randint(1, 99)
        color = "#ef4444" if rnd.random() < .14 else "#60a5fa"
        size = rnd.choice((0, 0, 1))
        points += [f"{x}vw {y}vh 0 {size}px {color}", f"{x}vw {y + 100}vh 0 {size}px {color}"]
    return ",".join(points)


@st.cache_resource
def attempts():
    return {}


def lock_left(key):
    now = time.time()
    tries = [t for t in attempts().get(key, []) if now - t < 300]
    attempts()[key] = tries
    return int(tries[0] + 300 - now) if len(tries) >= 5 else 0


def notice(text, kind="err"):
    st.markdown(f'<div class="note {kind}">{html.escape(text)}</div>', unsafe_allow_html=True)


def enter(name):
    notice("تم التحقق من الهوية، جارٍ فتح مركز التحكم…", "good")
    st.session_state.user = name
    time.sleep(0.7)
    st.rerun()


def login():
    st.markdown("<style>" + LOGIN_CSS.replace("__STARS__", stars_css()) + "</style>", unsafe_allow_html=True)
    st.html(LOGIN_JS, unsafe_allow_javascript=True)
    users = load(ACCOUNTS, {})
    first = not users and not DEMO
    rules = ('<div class="rules" id="pwrules"><span data-r="len">8 خانات أو أكثر</span><span data-r="up">حرف كبير</span>'
             '<span data-r="num">رقم</span><span data-r="sym">رمز مثل $ #</span></div><div class="bar"><i id="pwbar"></i></div>')
    caps = '<div class="note warn capsnote" style="display:none">⚠ زر Caps Lock مفعّل</div>'
    _, middle, _ = st.columns([1, 1.4, 1])
    with middle, st.container(key="loginbox"):
        st.markdown(
            f'<div class="hero"><img class="logo" alt="" src="data:image/svg+xml;base64,{logo_svg()}"/>'
            '<div class="brand">SmartIDS</div><div class="tag">نظام ذكي لكشف الهجمات وتصنيفها وحماية الملفات</div>'
            '<div class="by">BY ABDULLAH SABEH</div>'
            '<div class="chips"><span class="live"><i></i>النظام متصل</span><span>Random Forest</span>'
            '<span>Isolation Forest</span><span>CIC-IDS2017</span></div></div>', unsafe_allow_html=True)
        if first:
            st.markdown('<div class="ttl"><b>إنشاء حساب المدير</b><small>أول تشغيل: هذا الحساب يملك كل الصلاحيات</small></div>',
                        unsafe_allow_html=True)
            with st.form("login", border=False):
                name = st.text_input("👤  اسم المستخدم", placeholder="اكتب اسم المستخدم", key="f_name").strip()
                password = st.text_input("🔑  كلمة المرور", type="password", placeholder="••••••••", key="f_pw")
                confirm = st.text_input("🔑  تأكيد كلمة المرور", type="password", placeholder="أعد كتابتها", key="f_pw2")
                st.markdown(rules + caps, unsafe_allow_html=True)
                ok = st.form_submit_button("إنشاء الحساب والدخول", width="stretch")
            if ok:
                check(name, password, confirm, users, True)
        else:
            tab_in, tab_up = st.tabs(["🔐  تسجيل الدخول", "✨  حساب جديد"])
            with tab_in:
                with st.form("login", border=False):
                    name = st.text_input("👤  اسم المستخدم", placeholder="اكتب اسم المستخدم", key="l_name").strip()
                    password = st.text_input("🔑  كلمة المرور", type="password", placeholder="••••••••", key="l_pw")
                    st.markdown(caps, unsafe_allow_html=True)
                    ok = st.form_submit_button("دخول إلى النظام", width="stretch")
                if ok:
                    check(name, password, None, users, False)
            with tab_up:
                st.markdown('<div class="ttl" style="border:0;margin-top:2px;padding-top:0"><small>حساب جديد: يستطيع إضافة ملف للحماية '
                            'واستقبال الإشعارات على هاتفه فقط. باقي الصلاحيات يمنحها المدير.</small></div>', unsafe_allow_html=True)
                with st.form("signup", border=False):
                    name = st.text_input("👤  اسم المستخدم", placeholder="اختر اسماً لحسابك", key="r_name").strip()
                    password = st.text_input("🔑  كلمة المرور", type="password", placeholder="كلمة مرور قوية", key="r_pw")
                    confirm = st.text_input("🔑  تأكيد كلمة المرور", type="password", placeholder="أعد كتابتها", key="r_pw2")
                    st.markdown(rules + caps, unsafe_allow_html=True)
                    done = st.form_submit_button("إنشاء الحساب", width="stretch")
                if done:
                    register(name, password, confirm)
            if st.button("👁  دخول كضيف متفرج (عرض فقط)", width="stretch", key="guest"):
                st.session_state.user = GUEST
                st.rerun()
        with st.expander("التعريف والإرشادات"):
            about()
        st.markdown('<div class="foot">🔒 كلمات المرور مُشفّرة بـ PBKDF2‑SHA256 · مشروع تخرج · SmartIDS</div>',
                    unsafe_allow_html=True)


def register(name, password, confirm):
    if password != confirm:
        return notice("كلمتا المرور غير متطابقتين.")
    if len(load(ACCOUNTS, {})) >= 100:
        return notice("وصل عدد الحسابات إلى الحد الأقصى.", "warn")
    if add_user(name, password, "user", list(REG_PERMS)):
        enter(name)


def check(name, password, confirm, users, first):
    if first:
        if password != confirm:
            return notice("كلمتا المرور غير متطابقتين.")
        if add_user(name, password, "admin"):
            enter(name)
        return
    key = name.lower()
    wait = lock_left(key)
    if wait:
        return notice(f"تم تجميد المحاولات لهذا الحساب مؤقتاً. حاول بعد {wait} ثانية.", "warn")
    user = users.get(name)
    expected = user["hash"] if user else "0" * 64
    given = hashed(password, user["salt"] if user else "00" * 16)
    if user and hmac.compare_digest(given, expected):
        attempts().pop(key, None)
        return enter(name)
    attempts().setdefault(key, []).append(time.time())
    time.sleep(0.8)
    st.markdown("<style>.st-key-loginbox {animation:shake .45s !important;}</style>", unsafe_allow_html=True)
    notice(f"اسم المستخدم أو كلمة المرور غير صحيحة. المحاولات المتبقية: {max(0, 5 - len(attempts()[key]))}")


def block(ip, reason, auto=False):
    if not (auto or can("firewall")):
        return st.error("ليس لديك صلاحية الحظر.")
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return st.error("عنوان IP غير صالح.")
    if ipaddress.ip_address(ip).is_loopback:
        return st.error("لا يمكن حظر جهازك نفسه.")
    blocked = load(BLOCKED, {})
    blocked[ip] = {"reason": reason, "time": f"{datetime.now():%Y-%m-%d %H:%M:%S}"}
    save(BLOCKED, blocked)
    firewall("add", ip)


def firewall(action, ip):
    if not cfg["firewall"]:
        return
    command = ["netsh", "advfirewall", "firewall", action, "rule", f"name=SmartIDS {ip}"]
    if action == "add":
        command += ["dir=in", "action=block", f"remoteip={ip}"]
    if subprocess.run(command, capture_output=True).returncode:
        st.toast("تعذر تعديل جدار ويندوز. شغّل PowerShell كمسؤول.")


def read_alerts():
    stamp = LOG.stat().st_mtime_ns if LOG.exists() else 0
    return parse_alerts(stamp, cfg["danger"], cfg["confidence"])


@st.cache_data(show_spinner=False, max_entries=3)
def parse_alerts(stamp, danger, confidence_limit):
    try:
        df = pd.read_csv(LOG)
    except (FileNotFoundError, pd.errors.EmptyDataError):
        df = pd.DataFrame(columns=["time", "source", "attack", "severity", "details"])
    df["time"] = pd.to_datetime(df["time"])
    df["name"] = df["attack"].map(lambda a: ATTACKS.get(a, (a,))[0])
    df["level"] = df["attack"].map(lambda a: ATTACKS.get(a, (a, "", 50))[2])
    confidence = df["details"].astype(str).str.extract(r"confidence=(\d+)")[0].astype(float).fillna(100)
    df["danger"] = (df["level"] >= danger) & (confidence >= confidence_limit)
    seeds = [int(hashlib.md5(f"{i}{a}".encode()).hexdigest(), 16) % len(SOURCES)
             for i, a in zip(df.index, df["attack"])]
    df["ip"] = [SOURCES[s][0] if src == "AI" else "" for s, src in zip(seeds, df["source"])]
    return df


def wav_bytes(tone, rate=22050):
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as f:
        f.setnchannels(1)
        f.setsampwidth(2)
        f.setframerate(rate)
        f.writeframes((np.clip(tone, -1, 1) * 32767).astype(np.int16).tobytes())
    return buffer.getvalue()


@st.cache_data(show_spinner=False, max_entries=64)
def siren(volume, variant):
    rate = 22050
    t = np.linspace(0, 0.7, int(rate * 0.7), endpoint=False)
    phase = 2 * np.pi * np.cumsum(800 + 400 * np.sin(2 * np.pi * 2.5 * t)) / rate
    tone = (np.sin(phase) + 0.3 * np.sin(2 * phase)) * np.minimum(1, (0.7 - t) * 8) * 0.5 * volume / 100
    return wav_bytes(np.concatenate([tone, np.zeros(variant)]))


@st.cache_data(show_spinner=False)
def click_sound(volume):
    t = np.linspace(0, 0.09, int(22050 * 0.09), endpoint=False)
    return wav_bytes(np.sin(2 * np.pi * 1300 * t) * np.exp(-t * 55) * 0.6 * volume / 100)


def sound_format():
    return "audio/mpeg" if SOUND.exists() and SOUND.read_bytes()[:4] != b"RIFF" else "audio/wav"


def sound_bytes(n):
    if SOUND.exists():
        return SOUND.read_bytes() + b"\0" * (n % 64 + 1)  # a new element makes the browser play it again
    return siren(cfg["volume"], n % 50)


def ring():
    beep = st.session_state.get("beep")
    if cfg["sound"] and beep and time.time() - beep[1] < 3:
        st.audio(sound_bytes(beep[0]), format=sound_format(), autoplay=True)


def send_all(text, s):
    """send one message through every enabled channel; returns result lines (no Streamlit calls)"""
    out = []
    if s.get("ntfy"):
        topic = s.get("ntfy_topic", "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", topic):
            out.append("اسم قناة ntfy غير صالح")
        else:
            try:
                server = s.get("ntfy_server", "https://ntfy.sh").rstrip("/")
                request = urllib.request.Request(f"{server}/{topic}", text.encode("utf-8"),
                                                 {"Title": "SmartIDS Alert", "Priority": "high", "Tags": "rotating_light"})
                urllib.request.urlopen(request, timeout=10)
                out.append("أُرسل إشعار ntfy")
            except Exception as error:
                out.append(f"فشل ntfy: {type(error).__name__}")
    if s.get("telegram"):
        try:
            body = urllib.parse.urlencode({"chat_id": s["chat"], "text": text}).encode()
            urllib.request.urlopen(f"https://api.telegram.org/bot{s['token']}/sendMessage", body, timeout=5)
            out.append("أُرسل تلغرام")
        except Exception as error:
            out.append(f"فشل تلغرام: {type(error).__name__}")
    if s.get("email"):
        mail = EmailMessage()
        mail["Subject"], mail["From"], mail["To"] = "SmartIDS Alert", s["sender"], s["receiver"]
        mail.set_content(text)
        password = s["app_password"].replace(" ", "")
        last = None
        for port in (587, 465):
            try:
                if port == 587:
                    server = smtplib.SMTP("smtp.gmail.com", 587, timeout=15)
                    server.starttls()
                else:
                    server = smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15)
                with server:
                    server.login(s["sender"], password)
                    server.send_message(mail)
                out.append("أُرسل البريد")
                last = None
                break
            except Exception as error:
                last = error
        if last:
            out.append(f"فشل البريد: {type(last).__name__}")
    return out


def notify(text):
    for line in send_all(text, cfg):
        st.toast(line)


@st.cache_resource
def start_notifier():
    """background thread: a message for every dangerous alert, even if no page is open.
    The owner's channels get everything; each user's own phone gets the network alerts plus the alerts of their own files."""
    shared = {"last": "لم يُرسل شيء بعد"}
    pending, last_sent = {}, {}

    def dangerous(df, s):
        level = df["attack"].map(lambda a: ATTACKS.get(a, (a, "", 50))[2])
        conf = df["details"].astype(str).str.extract(r"confidence=(\d+)")[0].astype(float).fillna(100)
        keep = (level >= s["danger"]) & (conf >= s["confidence"])
        rows = df[keep].copy()
        rows["level"] = level[keep]
        return rows

    def compose(rows):
        if len(rows) > 3:
            names = "، ".join(dict.fromkeys(ATTACKS.get(r.attack, (r.attack,))[0] for r in rows.itertuples()))
            return [f"⚠️ SmartIDS: {len(rows)} إنذاراً خطيراً: {names}"]
        out = []
        for r in rows.itertuples():
            text = f"⚠️ SmartIDS: {ATTACKS.get(r.attack, (r.attack,))[0]} ({r.attack}) | خطر {int(r.level)}/100 | {r.time}"
            if r.source == "FileGuard":
                text += " | " + re.sub(r"\s*\|\s*owner=.*$", "", str(r.details))
            out.append(text)
        return out

    def mine(r, name, user):
        if r.source != "FileGuard":
            return True
        owner = re.search(r"\|\s*owner=(.*)$", str(r.details))
        return user.get("role") == "admin" or "files" in user.get("perms", []) or (owner and owner.group(1).strip() == name)

    def loop():
        seen = None
        while True:
            try:
                s = {**DEFAULTS, **load(SETTINGS, {})}
                df = pd.read_csv(LOG) if LOG.exists() else pd.DataFrame(columns=["time", "source", "attack", "severity", "details"])
                while len(df) and df.iloc[-1].isna().any():
                    df = df.iloc[:-1]  # last line may be half written
                if seen is None:
                    seen = len(df)
                elif len(df) < seen:
                    seen = 0
                new, seen = df.iloc[seen:], len(df)
                rows = dangerous(new, s) if len(new) else new
                if len(rows):
                    if s.get("ntfy") or s.get("telegram") or s.get("email"):
                        for text in compose(rows):
                            shared["last"] = f"{datetime.now():%H:%M:%S} — " + "، ".join(send_all(text, s))
                    for name, user in load(ACCOUNTS, {}).items():
                        if user.get("ntfy") and (user.get("role") == "admin" or "notify" in user.get("perms", [])):
                            pending.setdefault(name, []).extend(r for r in rows.itertuples() if mine(r, name, user))
                accounts = load(ACCOUNTS, {})
                for name in list(pending):
                    user, topic = accounts.get(name, {}), accounts.get(name, {}).get("ntfy_topic", "").strip()
                    if not pending[name] or time.time() - last_sent.get(name, 0) < 5:
                        continue
                    batch = pd.DataFrame(pending.pop(name), columns=["Index", "time", "source", "attack", "severity", "details", "level"])
                    if user.get("ntfy") and re.fullmatch(r"[A-Za-z0-9_-]{8,64}", topic):
                        last_sent[name] = time.time()
                        cfg_user = {"ntfy": True, "ntfy_topic": topic, "ntfy_server": s.get("ntfy_server", "https://ntfy.sh")}
                        for text in compose(batch):
                            result = send_all(text, cfg_user)
                        shared["last"] = f"{datetime.now():%H:%M:%S} — للمستخدم {name}: " + "، ".join(result)
            except Exception as error:
                shared["last"] = f"{datetime.now():%H:%M:%S} — خطأ: {type(error).__name__}"
            time.sleep(1)

    threading.Thread(target=loop, daemon=True).start()
    return shared


@st.cache_resource
def start_demo_feed():
    """public demo only: replays recorded traffic again and again so visitors always see a live dashboard"""
    def loop():
        while True:
            try:
                if LOG.exists() and LOG.stat().st_size > 200_000:
                    LOG.unlink()
                subprocess.run([sys.executable, str(BASE_DIR / "src" / "detect.py")], timeout=180)
            except Exception:
                pass
            time.sleep(20)

    threading.Thread(target=loop, daemon=True).start()


@st.fragment(run_every=1)
def engine():
    """sound, auto blocking and notifications, on every page"""
    df = read_alerts()
    seen = st.session_state.get("seen", len(df))
    new = df.iloc[seen:]
    st.session_state.seen = len(df)
    if new.empty:
        return ring()
    st.session_state.beep = (st.session_state.get("beep", (0, 0))[0] + 1, time.time())
    blocked = load(BLOCKED, {})
    for attack, rule in cfg["rules"].items():
        counts = df[(df["attack"] == attack) & (df["ip"] != "")]["ip"].value_counts()
        for ip, count in counts.items():
            if rule["on"] and count >= rule["limit"] and ip not in blocked and attack in set(new["attack"]):
                block(ip, f"حظر تلقائي: {ATTACKS[attack][0]}", auto=True)
                blocked = load(BLOCKED, {})
                st.toast(f"تم حظر {ip} تلقائياً")
    ring()


PROT = BASE_DIR / "protected_items.json"
BACKUP2 = BASE_DIR / "backup2"
FILE_LIMIT, DIR_LIMIT = 20 * 1024 * 1024, 300


def files_of(key, kind):
    root = Path(key)
    if kind == "file":
        return {root.name: root} if root.is_file() else {}
    return {str(f.relative_to(root)): f for f in root.rglob("*") if f.is_file()} if root.is_dir() else {}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def backup_dir(key):
    return BACKUP2 / hashlib.sha1(key.encode()).hexdigest()


def snapshot(key, kind):
    base = {}
    for rel, f in files_of(key, kind).items():
        try:
            if f.stat().st_size <= FILE_LIMIT:
                target = backup_dir(key) / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, target)
                base[rel] = digest(f)
        except OSError:
            pass
    return base


@st.cache_resource
def start_guard():
    shared = {"status": {}, "count": 0}
    (BASE_DIR / "protected").mkdir(exist_ok=True)
    if not PROT.exists():
        save(PROT, {str(BASE_DIR / "protected"): {"kind": "dir", "paused": False}})

    def loop():
        baseline, known = {}, {}
        while True:
            try:
                items = load(PROT, {})
                for key in [k for k in baseline if k not in items]:
                    baseline.pop(key)
                    shared["status"].pop(key, None)
                total = 0
                for key, meta in items.items():
                    kind = meta["kind"]
                    if meta.get("paused"):
                        baseline.pop(key, None)
                        shared["status"][key] = "معلّقة"
                        continue
                    if key not in baseline:
                        baseline[key], known[key] = snapshot(key, kind), set()
                        shared["status"][key] = "محمية"
                    total += len(baseline[key])
                    for rel, original in baseline[key].items():
                        f = Path(key) if kind == "file" else Path(key) / rel
                        try:
                            if f.is_file() and digest(f) == original:
                                continue
                            action = "modified" if f.exists() else "deleted"
                            f.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(backup_dir(key) / rel, f)
                        except OSError:
                            continue
                        owner = f" | owner={meta['owner']}" if meta.get("owner") else ""
                        log_alert("FileGuard", f"File {action}", "High", f"{rel} restored{owner}")
                        shared["status"][key] = f"استُعيد: {rel}"
                    if kind == "dir":
                        for rel in files_of(key, kind):
                            if rel not in baseline[key] and rel not in known[key]:
                                known[key].add(rel)
                                log_alert("FileGuard", "New file", "Medium", f"{rel}" + (f" | owner={meta['owner']}" if meta.get("owner") else ""))
                shared["count"] = total
            except Exception:
                pass
            time.sleep(2)

    threading.Thread(target=loop, daemon=True).start()
    return shared


def add_protected(raw, owner=""):
    path = Path(raw.strip().strip('"').strip("'"))
    text = str(path).lower()
    if not path.exists():
        return st.error("المسار غير موجود.")
    path = path.resolve()
    if path.parent == path or text.startswith(("c:\\windows", "c:\\program files")) or BASE_DIR in (path, *path.parents):
        return st.error("لا يمكن حماية هذا المسار (نظام ويندوز أو مجلد المشروع).")
    kind = "file" if path.is_file() else "dir"
    if kind == "file" and path.stat().st_size > FILE_LIMIT:
        return st.error("الملف أكبر من 20 ميجابايت.")
    if kind == "dir" and len(files_of(str(path), "dir")) > DIR_LIMIT:
        return st.error(f"المجلد فيه أكثر من {DIR_LIMIT} ملفاً.")
    items = load(PROT, {})
    if str(path) in items:
        return st.info("هذا المسار محمي أصلاً.")
    items[str(path)] = {"kind": kind, "paused": False, "owner": owner}
    save(PROT, items)
    st.success("أُضيف للحماية، وتبدأ خلال ثانيتين.")


def files_page():
    st.header("حماية الملفات")
    me = st.session_state.user
    if me == GUEST:
        return st.info("الضيف المتفرج لا يرى الملفات المحمية ولا يضيفها. أنشئ حساباً لتستطيع ذلك.")
    shared = start_guard()
    manage, add = can("files"), can("add_files")
    if manage or add:
        with st.form("protect", clear_on_submit=True):
            raw = st.text_input("مسار ملف أو مجلد", placeholder=r"C:\Users\DELL\Documents\important.docx")
            if st.form_submit_button("إضافة للحماية") and raw:
                add_protected(raw, me)
        st.caption("للحصول على المسار: اضغط بالزر الأيمن على الملف ثم Copy as path.")
    else:
        st.info("عرض فقط: ليس لديك صلاحية إضافة ملفات للحماية. اطلبها من المدير.")
    items = load(PROT, {})
    if not manage:
        items = {k: v for k, v in items.items() if v.get("owner") == me}
    if not items:
        return st.info("لا توجد عناصر محمية.")
    st.dataframe(pd.DataFrame([{"المسار": k, "النوع": "ملف" if v["kind"] == "file" else "مجلد",
                                "الحالة": shared["status"].get(k, "قيد البدء"), "المالك": v.get("owner") or "-"}
                               for k, v in items.items()]), width="stretch", hide_index=True)
    if manage:
        chosen = st.selectbox("اختر عنصراً", list(items))
        a, b = st.columns(2)
        paused = items[chosen].get("paused")
        if a.button("استئناف الحماية" if paused else "إيقاف مؤقت"):
            items[chosen]["paused"] = not paused
            save(PROT, items)
            st.rerun()
        if b.button("إزالة من الحماية"):
            del items[chosen]
            save(PROT, items)
            shutil.rmtree(backup_dir(chosen), ignore_errors=True)
            st.rerun()
    else:
        st.caption("تستطيع إضافة ملفاتك فقط. الإيقاف والإزالة بيد المدير.")
    st.caption("الاسترجاع يتم خلال ثانيتين من أي تعديل أو حذف، والحد 20 ميجابايت للملف و300 ملف للمجلد. "
               "وتعمل الحماية ما دامت اللوحة تعمل.")


def card(title, value, color):
    st.markdown(f'<div class="kpi" style="--c:{color}">{title}<b>{value}</b></div>', unsafe_allow_html=True)


def draw(fig, title, key, height=260):
    with st.container(border=True):
        st.markdown(f"**{title}**")
        dark(fig).update_layout(height=height, margin=dict(l=8, r=8, t=8, b=8))
        st.plotly_chart(fig, width="stretch", key=key, theme=None)


def cinema_map(df):
    counts = df["ip"].value_counts()
    active = set(df[(datetime.now() - df["time"]).dt.total_seconds() < 15]["ip"])
    blocked = load(BLOCKED, {})
    home_lat, home_lon = 33.3, 44.4
    globe = go.Figure()

    def point(lat, lon, size, color, text=None, hover=None):
        globe.add_trace(go.Scattergeo(lat=[lat], lon=[lon], mode="markers+text" if text else "markers",
                        marker={"size": size, "color": color}, text=text, textposition="top center",
                        textfont={"color": "#e0f2fe", "size": 13}, hovertext=hover, hoverinfo="text"))

    for ip, country, lat, lon in SOURCES:
        total = int(counts.get(ip, 0))
        if not total:
            continue
        rgb = "148,163,184" if ip in blocked else "255,45,85" if ip in active else "255,159,10"
        for width, alpha in ((10, .08), (5, .22), (1.6, 1)):
            globe.add_trace(go.Scattergeo(lat=[lat, home_lat], lon=[lon, home_lon], mode="lines",
                            line={"width": width, "color": f"rgba({rgb},{alpha})"}, hoverinfo="skip"))
        hover = f"{country} | {ip} | {total}" + (" | محظور" if ip in blocked else "")
        point(lat, lon, 22, f"rgba({rgb},.22)")
        point(lat, lon, 8, f"rgb({rgb})", country, hover)
    pulse = 30 + 10 * (int(time.time()) % 2)
    for size, alpha in ((pulse + 20, .08), (pulse, .2), (11, 1)):
        point(home_lat, home_lon, size, f"rgba(0,245,255,{alpha})")
    point(home_lat, home_lon, 1, "#00f5ff", "BAGHDAD")
    globe.update_geos(projection_type="orthographic",
                      projection_rotation={"lon": 35 + 25 * np.sin(time.time() / 20), "lat": 24},
                      showocean=True, oceancolor="#020b1f", showland=True, landcolor="#0b2545",
                      showcountries=True, countrycolor="#155e75", coastlinecolor="#22d3ee",
                      showframe=True, framecolor="#22d3ee", bgcolor="#01040c",
                      lataxis={"showgrid": True, "gridcolor": "#0e3a52"},
                      lonaxis={"showgrid": True, "gridcolor": "#0e3a52"})
    globe.update_layout(height=580, showlegend=False, paper_bgcolor="#01040c",
                        margin=dict(l=0, r=0, t=55, b=10),
                        title={"text": "◉ GLOBAL THREAT MAP  |  SIMULATION", "x": .02,
                               "font": {"color": "#22d3ee", "size": 16, "family": "Consolas"}})
    st.plotly_chart(globe, width="stretch", key="globe", theme=None)


def kpi(title, value, color, note):
    st.markdown(f'<div class="kpi" style="--c:{color}">{title}<b>{value}</b><small>{note}</small></div>',
                unsafe_allow_html=True)


def needle_gauge(level):
    def point(value, radius):
        angle = np.radians(210 - 2.4 * value)
        return f"{150 + radius * np.cos(angle):.1f},{120 - radius * np.sin(angle):.1f}"

    zones = "".join(
        f'<path d="M {point(lo, 92)} A 92 92 0 0 1 {point(hi, 92)}" fill="none" stroke="{c}" stroke-width="14"/>'
        for lo, hi, c in ((0, 40, "#22c55e"), (40, 70, "#facc15"), (70, 85, "#f97316"), (85, 100, "#ef4444")))
    marks = "".join(
        f'<line x1="{point(v, 80).split(",")[0]}" y1="{point(v, 80).split(",")[1]}" '
        f'x2="{point(v, 72).split(",")[0]}" y2="{point(v, 72).split(",")[1]}" stroke="#e2e8f0" stroke-width="2"/>'
        for v in range(0, 101, 10))
    numbers = "".join(
        f'<text x="{point(v, 60).split(",")[0]}" y="{point(v, 60).split(",")[1]}" font-size="10" '
        f'text-anchor="middle" fill="#94a3b8">{v}</text>' for v in range(0, 101, 20))
    st.image(f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 205" font-family="Arial">
<circle cx="150" cy="103" r="102" fill="#0f172a" stroke="#334155" stroke-width="3"/>
<g transform="translate(0,-17)">{zones}{marks}{numbers}
<g transform="rotate({2.4 * level - 120} 150 120)"><polygon points="146,126 150,40 154,126" fill="#ff2d55"/></g>
<circle cx="150" cy="120" r="10" fill="#e2e8f0" stroke="#64748b" stroke-width="3"/>
<text x="150" y="168" font-size="30" font-weight="bold" text-anchor="middle" fill="#22d3ee">{level}</text></g></svg>""",
             width="stretch")


def log_stamp():
    return LOG.stat().st_mtime_ns if LOG.exists() else 0


@st.cache_data(show_spinner=False, max_entries=4)
def donut_figure(stamp):
    df = parse_alerts(stamp, cfg["danger"], cfg["confidence"])
    fig = px.pie(df, names="name", hole=.62, color="name",
                 color_discrete_map={v[0]: v[1] for v in ATTACKS.values()})
    fig.update_traces(textinfo="none")
    dark(fig).update_layout(height=205, margin=dict(l=0, r=0, t=0, b=0), legend=dict(font=dict(size=11)),
                            annotations=[dict(text=f"<b>{len(df)}</b>", showarrow=False, font=dict(size=26, color="#e2e8f0"))])
    return fig


@st.cache_data(show_spinner=False, max_entries=4)
def candle_figure(stamp):
    df = parse_alerts(stamp, cfg["danger"], cfg["confidence"])
    ohlc = df.set_index("time").resample("5s").size().resample("30s").ohlc().tail(30)
    fig = go.Figure(go.Candlestick(x=ohlc.index, open=ohlc["open"], high=ohlc["high"], low=ohlc["low"],
                    close=ohlc["close"], showlegend=False, increasing_line_color="#0d9488",
                    decreasing_line_color="#ef4444"))
    for label, tone in (("زيادة وتيرة الهجوم (صعود)", "#0d9488"), ("انخفاض وتيرة الهجوم (هبوط)", "#ef4444")):
        fig.add_scatter(x=[None], y=[None], mode="markers", name=label,
                        marker={"color": tone, "symbol": "square", "size": 10})
    fig.add_scatter(x=ohlc.index, y=ohlc["close"].rolling(5, min_periods=1).mean(),
                    line={"dash": "dot", "color": "#60a5fa"}, showlegend=False)
    dark(fig).update_layout(xaxis_rangeslider_visible=False, xaxis_title="الوقت",
                      yaxis_title="كثافة الهجمات", legend=dict(orientation="h", y=1.12, x=1, xanchor="right"))
    return fig


@st.cache_data(show_spinner=False, max_entries=8)
def spark_figure(stamp, color):
    df = parse_alerts(stamp, cfg["danger"], cfg["confidence"])
    trend = df.set_index("time")["level"].resample("30s").max().fillna(0).tail(20)
    fig = go.Figure(go.Scatter(x=trend.index, y=trend.values, fill="tozeroy", line={"color": color, "width": 2},
                               fillcolor=color + "33", hovertemplate="%{y}<extra></extra>"))
    fig.update_layout(height=105, margin=dict(l=0, r=0, t=0, b=0), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      xaxis={"visible": False}, yaxis={"visible": False, "range": [0, 100]})
    return fig


@st.cache_data(show_spinner=False, max_entries=16)
def map_figure(key, active, blocked):
    world, rows = go.Figure(), [f"🔴 العراق (المستهدف): {sum(c for _, c in key)}"]
    for ip, total in key:
        if not total:
            continue
        country, lat, lon = next((c, la, lo) for i, c, la, lo in SOURCES if i == ip)
        rows.append(f"{country}: {total}")
        tone = "#94a3b8" if ip in blocked else "#ef4444" if ip in active else "#14b8a6"
        world.add_trace(go.Scattergeo(lat=[lat, 33.3], lon=[lon, 44.4], mode="lines+markers",
                        line={"color": tone, "width": 1.5}, marker={"size": 7},
                        hovertext=f"{country}: {total}", hoverinfo="text"))
    world.add_trace(go.Scattergeo(lat=[33.3], lon=[44.4], mode="markers",
                    marker={"size": 13, "color": "#ef4444"}, hovertext="العراق", hoverinfo="text"))
    world.update_geos(showland=True, landcolor="#e2e8f0", showcoastlines=False, showframe=False,
                      projection_type="natural earth", bgcolor="#fff")
    world.update_layout(height=205, showlegend=False, margin=dict(l=0, r=0, t=0, b=0), paper_bgcolor="#fff",
                        annotations=[dict(x=0, y=0, xref="paper", yref="paper", text="<br>".join(rows),
                        showarrow=False, align="right", bgcolor="rgba(255,255,255,0.9)", bordercolor="#e2e8f0",
                        font={"size": 10, "color": "#334155"})])
    return world


def threat_panel(df, top):
    level = int(top["level"]) if top is not None else 0
    name, color = next((n, c) for limit, n, c in ((1, "آمن", "#22c55e"), (40, "منخفض", "#84cc16"),
                       (70, "متوسط", "#eab308"), (85, "مرتفع", "#f97316"), (101, "حرج", "#ef4444")) if level < limit)
    lit = -(-level // 20)
    bars = "".join(f'<i style="background:{color if i < lit else "#1b2a4d"};height:{16 + i * 10}px"></i>' for i in range(5))
    st.markdown(f'<div class="threat {"crit" if level >= 85 else ""}" style="--c:{color}">'
                f'<div class="tnum">{level}<small>/100</small></div><span class="chip">{name}</span>'
                f'<div class="tl">{bars}</div></div>', unsafe_allow_html=True)
    if len(df):
        st.plotly_chart(spark_figure(log_stamp(), color), width="stretch", key="spark", theme=None)
    st.caption("اتجاه الخطر خلال آخر 10 دقائق")


MAP_CSS = """
body{margin:0;background:#050d1c;font-family:'Segoe UI',Tahoma,sans-serif;color:#cfe3ff}
.p{background:#050d1c;padding:10px}
.top{display:flex;justify-content:space-between;font-family:Consolas,monospace;font-size:12px;color:#4da3ff;margin:0 2px 8px}
.top b{font-weight:600;color:#ff4d6a}
.row{display:flex;gap:12px}.m{flex:2.3;min-width:0}.m svg{display:block;width:100%;height:auto;border-radius:8px}
.s{flex:1;min-width:190px}.s h3{font:600 12px Consolas,monospace;color:#4da3ff;margin:0 0 8px}
.it{font-size:12px;padding:7px 9px;margin-bottom:6px;border-radius:6px;background:#0a1b36;border-right:3px solid var(--c);display:flex;justify-content:space-between;gap:6px}
.it span{color:#7aa7e0;direction:ltr}
"""


def to_xy(lat, lon):
    return round((lon + 180) / 360 * 680), round((90 - lat) / 180 * 300)


def threat_map(df):
    target = to_xy(33.3, 44.4)
    lookup = {ip: (country, *to_xy(lat, lon)) for ip, country, lat, lon in SOURCES}
    blocked = set(load(BLOCKED, {}))
    last = df.tail(6).iloc[::-1]
    arcs, seen = [], set()
    for _, row in df.tail(30).iloc[::-1].iterrows():
        ip = row["ip"]
        if ip and ip in lookup and ip not in seen and len(arcs) < 5:
            seen.add(ip)
            arcs.append(ip)
    svg_arcs = ""
    for n, ip in enumerate(arcs):
        _, x, y = lookup[ip]
        tx, ty = target
        path = f"M{x} {y}Q{(x + tx) // 2} {min(y, ty) - 70} {tx} {ty}"
        if ip in blocked:
            svg_arcs += f'<path d="{path}" fill="none" stroke="#7aa7e0" stroke-width="1.4" stroke-dasharray="4 4"/><circle cx="{x}" cy="{y}" r="4" fill="#7aa7e0"/>'
            continue
        dur, begin = 2 + n * .3, -n * .6
        svg_arcs += (
            f'<path d="{path}" fill="none" stroke="#ff4d6a" stroke-width="1" opacity=".35"/>'
            f'<path d="{path}" fill="none" stroke="#ff4d6a" stroke-width="2.4" stroke-linecap="round" pathLength="100" stroke-dasharray="14 100">'
            f'<animate attributeName="stroke-dashoffset" values="14;-100" dur="{dur}s" begin="{begin}s" repeatCount="indefinite"/></path>'
            f'<circle r="3" fill="#fff"><animateMotion dur="{dur}s" begin="{begin}s" repeatCount="indefinite" path="{path}"/></circle>'
            f'<circle cx="{x}" cy="{y}" r="4" fill="#ff4d6a"/>')
    flash = ""
    tx, ty = target
    svg = f"""<svg viewBox="0 0 680 300" role="img"><title>Threat map</title><defs>
<pattern id="d" width="7" height="7" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.3" fill="#2f7be0"/></pattern>
<clipPath id="land"><path d="M60 60l90-20 70 15 30 50-25 50-70 20-50-40z"/><path d="M175 175l50 10 25 60-30 40-40-50z"/><path d="M300 55l90-15 140 20 60 50-50 45-100 10-70-30-50-30z"/><path d="M330 130l60 15 20 70-30 50-45-50z"/><path d="M560 215l70 8 20 35-80 10z"/></clipPath></defs>
<rect width="680" height="300" fill="#050d1c"/>
<path d="M0 75h680M0 150h680M0 225h680M170 0v300M340 0v300M510 0v300" fill="none" stroke="#0e2a52" stroke-width=".6"/>
<rect width="680" height="300" fill="url(#d)" clip-path="url(#land)" opacity=".85"/>
{svg_arcs}
<g fill="none" stroke="#2f9bff" stroke-width="1.6">
<circle cx="{tx}" cy="{ty}" r="8"><animate attributeName="r" values="8;42" dur="1.8s" repeatCount="indefinite"/><animate attributeName="opacity" values="1;0" dur="1.8s" repeatCount="indefinite"/></circle>
<circle cx="{tx}" cy="{ty}" r="8"><animate attributeName="r" values="8;42" dur="1.8s" begin="-.9s" repeatCount="indefinite"/><animate attributeName="opacity" values="1;0" dur="1.8s" begin="-.9s" repeatCount="indefinite"/></circle></g>
<circle cx="{tx}" cy="{ty}" r="7" fill="#2f9bff"/><circle cx="{tx}" cy="{ty}" r="3" fill="#fff"/>{flash}</svg>"""
    page = ("<style>body{margin:0;background:#050d1c}svg{display:block;width:100%;height:auto}</style>" + svg)
    import streamlit.components.v1 as components
    components.html(page, height=190)
    rows = ""
    for _, r in last.head(3).iterrows():
        place = lookup.get(r["ip"], ("محلي",))[0]
        color = "#ff4d6a" if r["danger"] else "#3b82f6"
        rows += (f'<div style="font-size:12px;padding:4px 8px;margin-top:4px;border-radius:6px;background:#0a1b36;color:#cfe3ff;'
                 f'border-right:3px solid {color};display:flex;justify-content:space-between;direction:rtl">'
                 f'<b>{html.escape(str(r["name"]))}</b><span style="color:#7aa7e0;direction:ltr">'
                 f'{html.escape(place)} | {r["time"]:%H:%M:%S}</span></div>')
    st.markdown(rows or "لا إنذارات بعد", unsafe_allow_html=True)


@st.fragment(run_every=cfg["refresh"])
def monitor():
    df = read_alerts()
    recent = df[(datetime.now() - df["time"]).dt.total_seconds() < 15]
    top = recent.loc[recent["level"].idxmax()] if len(recent) else None
    text, color, back = (f"⚠️ تهديد نشط: {top['name']}", "#f87171", "") if top is not None else (
        "✅ لا يوجد تهديد نشط | لا إنذارات خلال آخر 15 ثانية", "#4ade80", "")
    st.markdown(f'<div class="banner" style="--c:{color}">{text}</div>',
                unsafe_allow_html=True)
    files = start_guard()["count"]
    a, b, c = st.columns(3)
    with a:
        kpi("كل الإنذارات", len(df), "#60a5fa", "إجمالي الإنذارات الملتقطة")
    with b:
        kpi("الإنذارات الخطيرة", int(df["danger"].sum()), "#f87171", "تحتاج مراجعة فورية")
    with c:
        kpi("ملفات المجلد المحمي", files, "#4ade80", "ملفات داخل المجلد المحمي")
    a, b, c = st.columns([1, 1, 1.5])
    with a.container(border=True, height=330):
        st.markdown("**مستوى الخطر الحالي**")
        threat_panel(df, top)
    with b.container(border=True, height=330):
        st.markdown("**أنواع الهجمات**")
        st.plotly_chart(donut_figure(log_stamp()), width="stretch", key="pie", theme=None)
    with c.container(border=True, height=330):
        st.markdown("**خريطة الهجمات المباشرة (مصادر محاكاة)**")
        threat_map(df)
    if df.empty:
        return
    draw(candle_figure(log_stamp()), "مخطط الشموع اليابانية لتتبع كثافة الهجمات", "candles", 320)


def analysis():
    st.header("تحليل الهجمات")
    df = read_alerts()
    attack = st.selectbox("نوع الهجوم", list(ATTACKS), format_func=lambda a: ATTACKS[a][0])
    chosen = df[df["attack"] == attack]
    card("عدد مرات الظهور", len(chosen), ATTACKS[attack][1])
    if len(chosen):
        counts = chosen.set_index("time").resample("5s").size()
        draw(px.area(x=counts.index, y=counts.values, color_discrete_sequence=[ATTACKS[attack][1]],
                       labels={"x": "الوقت", "y": "العدد"}),
             "النشاط مع الوقت", "area")
        st.dataframe(chosen[["time", "name", "ip", "details"]], width="stretch", hide_index=True)


def firewall_page():
    st.header("قواعد الجدار الناري والحظر")
    allowed = can("firewall")
    if not allowed:
        st.info("عرض فقط: ليس لديك صلاحية التعديل. اطلبها من المدير.")
    else:
        with st.form("block", clear_on_submit=True):
            ip = st.text_input("عنوان IP جديد")
            if st.form_submit_button("حظر العنوان") and ip:
                block(ip, "حظر يدوي")
    blocked = load(BLOCKED, {})
    if blocked:
        st.dataframe(pd.DataFrame(blocked).T.rename_axis("IP"), width="stretch")
        if allowed:
            chosen = st.selectbox("اختر عنواناً", list(blocked))
            if st.button("إلغاء الحظر"):
                del blocked[chosen]
                save(BLOCKED, blocked)
                firewall("delete", chosen)
                st.rerun()
    else:
        st.info("لا توجد عناوين محظورة.")
    st.subheader("الحظر التلقائي لكل هجوم")
    with st.form("rules"):
        rules = {}
        for attack, rule in cfg["rules"].items():
            a, b = st.columns(2)
            on = a.toggle(ATTACKS[attack][0], rule["on"], disabled=not allowed)
            limit = b.number_input("عدد المحاولات", 1, 100, rule["limit"], key=f"limit_{attack}", disabled=not allowed)
            rules[attack] = {"on": on, "limit": limit}
        if st.form_submit_button("حفظ القواعد", disabled=not allowed):
            save(SETTINGS, {**cfg, "rules": rules})
            st.success("تم الحفظ.")


def settings_page():
    st.header("مركز التحكم والإعدادات")
    if not can("settings"):
        return st.warning("ليس لديك صلاحية تغيير الإعدادات. اطلبها من المدير.")
    tabs = st.tabs(["عام", "الصوت", "الكشف", "الإشعارات", "المستخدمون", "النظام"])

    def keep(new):
        save(SETTINGS, {**cfg, **new})
        st.rerun()

    with tabs[0], st.form("general"):
        owner = st.text_input("اسم صاحب المشروع", cfg["owner"])
        refresh = st.slider("تحديث البيانات كل (ثانية)", 1, 30, cfg["refresh"])
        firewall_on = st.toggle("تطبيق الحظر على جدار ويندوز (يحتاج مسؤول)", cfg["firewall"])
        if st.form_submit_button("حفظ"):
            keep({"owner": owner, "refresh": refresh, "firewall": firewall_on})
    with tabs[1]:
        with st.form("sound"):
            on = st.toggle("صوت الإنذار", cfg["sound"])
            volume = st.slider("مستوى الصوت", 0, 100, cfg["volume"])
            upload = st.file_uploader("ملف صوت الإنذار", type=["wav", "mp3"])
            if st.form_submit_button("حفظ"):
                if upload:
                    SOUND.write_bytes(upload.getvalue())
                keep({"sound": on, "volume": volume})
        a, b = st.columns(2)
        if a.button("تجربة الصوت"):
            st.audio(sound_bytes(int(time.time()) % 50), format=sound_format(), autoplay=True)
        if b.button("العودة للصوت الافتراضي") and SOUND.exists():
            SOUND.unlink()
            st.rerun()
    with tabs[2], st.form("detect"):
        danger = st.slider("يعتبر الهجوم خطيراً من درجة", 30, 100, cfg["danger"])
        confidence = st.slider("أقل ثقة للنموذج %", 0, 100, cfg["confidence"])
        if st.form_submit_button("حفظ"):
            keep({"danger": danger, "confidence": confidence})
    with tabs[3]:
        with st.form("notify"):
            new = {"ntfy": st.toggle("إشعارات ntfy (على الهاتف)", cfg.get("ntfy", False)),
                   "ntfy_topic": st.text_input("اسم قناة ntfy (سري)", cfg.get("ntfy_topic", "")),
                   "telegram": st.toggle("إشعارات تلغرام", cfg["telegram"]),
                   "token": st.text_input("رمز البوت", cfg["token"], type="password"),
                   "chat": st.text_input("Chat ID", cfg["chat"]),
                   "email": st.toggle("إشعارات البريد (Gmail)", cfg["email"]),
                   "sender": st.text_input("بريد المرسل", cfg["sender"]),
                   "app_password": st.text_input("كلمة مرور التطبيق", cfg["app_password"], type="password"),
                   "receiver": st.text_input("بريد المستلم", cfg["receiver"])}
            if st.form_submit_button("حفظ"):
                keep(new)
        if st.button("إرسال إشعار تجريبي"):
            notify("SmartIDS: رسالة تجريبية")
            st.toast("تمت المحاولة")
        st.caption("الإرسال التلقائي: رسالة لكل إنذار خطير، تعمل ما دامت اللوحة تعمل. آخر نتيجة: " + start_notifier()["last"])
    with tabs[4]:
        if load(ACCOUNTS, {}).get(st.session_state.user, {}).get("role") != "admin":
            st.info("إدارة المستخدمين للمدير فقط.")
        else:
            users = load(ACCOUNTS, {})
            for name, user in users.items():
                with st.expander(f"{name} ({'مدير' if user['role'] == 'admin' else 'مستخدم'})"):
                    if user["role"] == "admin":
                        st.caption("المدير يملك كل الصلاحيات.")
                        continue
                    perms = st.multiselect("الصلاحيات", list(PERMS), user.get("perms", []),
                                           format_func=PERMS.get, key=f"perms_{name}")
                    password = st.text_input("كلمة مرور جديدة (اختياري)", type="password", key=f"pw_{name}")
                    a, b = st.columns(2)
                    if a.button("حفظ", key=f"save_{name}"):
                        if password and not strong(password):
                            st.error("كلمة المرور ضعيفة.")
                        else:
                            user["perms"] = perms
                            if password:
                                user["salt"] = secrets.token_hex(16)
                                user["hash"] = hashed(password, user["salt"])
                            save(ACCOUNTS, users)
                            st.success("تم الحفظ.")
                    if b.button("حذف المستخدم", key=f"del_{name}"):
                        del users[name]
                        save(ACCOUNTS, users)
                        st.rerun()
            with st.form("newuser", clear_on_submit=True):
                st.subheader("إضافة مستخدم")
                name = st.text_input("الاسم").strip()
                password = st.text_input("كلمة المرور", type="password")
                perms = st.multiselect("الصلاحيات", list(PERMS), format_func=PERMS.get)
                if st.form_submit_button("إضافة") and add_user(name, password, "user", perms):
                    st.success("تمت الإضافة.")
    with tabs[5]:
        st.download_button("نسخة احتياطية من الإعدادات", json.dumps(
            {k: v for k, v in cfg.items() if k not in ("token", "app_password")}, ensure_ascii=False, indent=2),
            "settings_backup.json")
        if st.button("مسح قائمة الحظر") and can("firewall"):
            save(BLOCKED, {})
            st.success("تم المسح.")


def account_page():
    st.header("حسابي")
    users = load(ACCOUNTS, {})
    me = users.get(st.session_state.user)
    if not me:
        return st.warning("الحساب غير موجود.")
    granted = "، ".join(PERMS.get(p, p) for p in me.get("perms", [])) or "عرض فقط"
    st.caption("صلاحياتك: " + ("كل الصلاحيات (مدير)" if me.get("role") == "admin" else granted) + ". المدير وحده يعدّلها.")
    st.subheader("إشعارات الهاتف")
    if not can("notify"):
        st.info("ليس لديك صلاحية الإشعارات. اطلبها من المدير.")
    else:
        st.markdown("1. ثبّت تطبيق **ntfy** على هاتفك.  2. اضغط **+** واشترك باسم قناة سرّي من اختيارك.  "
                    "3. اكتب الاسم نفسه هنا وفعّل الإرسال. تصلك الإنذارات الخطيرة، وإنذارات ملفاتك أنت.")
        with st.form("mynotify"):
            on = st.toggle("أرسل لي الإنذارات الخطيرة على هاتفي", me.get("ntfy", False))
            topic = st.text_input("اسم قناتك (إنجليزي أو أرقام، من 8 إلى 64 حرفاً)", me.get("ntfy_topic", ""))
            if st.form_submit_button("حفظ"):
                topic = topic.strip()
                if on and not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", topic):
                    st.error("اسم القناة يجب أن يكون 8 إلى 64 حرفاً إنجليزياً أو رقماً أو - أو _")
                else:
                    me["ntfy"], me["ntfy_topic"] = on, topic
                    save(ACCOUNTS, users)
                    st.success("تم الحفظ.")
        if st.button("إرسال رسالة تجريبية", key="mytest") and time.time() - st.session_state.get("mytest", 0) > 10:
            st.session_state.mytest = time.time()
            topic = me.get("ntfy_topic", "").strip()
            lines = send_all("SmartIDS: رسالة تجريبية لحسابك", {"ntfy": True, "ntfy_topic": topic,
                                                                "ntfy_server": cfg.get("ntfy_server", "https://ntfy.sh")})
            st.toast("، ".join(lines))
    st.subheader("تغيير كلمة المرور")
    with st.form("mypw", clear_on_submit=True):
        old = st.text_input("كلمة المرور الحالية", type="password")
        new = st.text_input("كلمة المرور الجديدة", type="password")
        again = st.text_input("تأكيد الجديدة", type="password")
        if st.form_submit_button("تغيير"):
            if not hmac.compare_digest(hashed(old, me["salt"]), me["hash"]):
                st.error("كلمة المرور الحالية غير صحيحة.")
            elif new != again or not strong(new):
                st.error("الجديدة غير متطابقة أو ضعيفة (8 خانات، حرف كبير، رقم، رمز).")
            else:
                me["salt"] = secrets.token_hex(16)
                me["hash"] = hashed(new, me["salt"])
                save(ACCOUNTS, users)
                st.success("تم تغيير كلمة المرور.")


def report():
    st.header("السجل والتقارير")
    df = read_alerts()
    st.dataframe(df.iloc[::-1], width="stretch", hide_index=True)
    st.download_button("تنزيل التقرير", df.to_csv(index=False).encode("utf-8-sig"), "report.csv")


def performance():
    st.header("أداء النموذج")
    matrix = pd.read_csv(MODELS_DIR / "confusion_matrix.csv", index_col=0)
    draw(px.imshow(matrix.div(matrix.sum(axis=1), axis=0) * 100, text_auto=".1f", aspect="auto",
                   color_continuous_scale=[[0, "#0b1226"], [.12, "#12307a"], [.5, "#1d4ed8"], [1, "#2b7de9"]]), "مصفوفة الالتباس %", "matrix", 480)
    st.dataframe(pd.DataFrame(load(MODELS_DIR / "metrics.json", {})).T, width="stretch")


def setup_demo():
    """public mode: an optional admin whose password comes from a secret (never from the code)"""
    users, changed = load(ACCOUNTS, {}), False
    name, password = os.environ.get("SMARTIDS_ADMIN_USER", "admin").strip(), os.environ.get("SMARTIDS_ADMIN_PASSWORD", "")
    if name and name not in users and strong(password):
        salt = secrets.token_hex(16)
        users[name] = {"salt": salt, "hash": hashed(password, salt), "role": "admin", "perms": []}
        changed = True
    if changed:
        save(ACCOUNTS, users)


if DEMO:
    setup_demo()
if "user" not in st.session_state:
    login()
    st.stop()

st.markdown("<style>" + APP_CSS + "</style>", unsafe_allow_html=True)
if st.session_state.pop("theme_new", False):
    st.toast("فُعِّل الثيم الداكن الكامل: حدّث الصفحة (F5) مرة واحدة.", icon="🎨")

with st.sidebar:
    side_brand()
    pages = {"المراقبة المباشرة": monitor, "تحليل الهجمات": analysis, "الجدار الناري والحظر": firewall_page,
             "السجل والتقارير": report, "أداء النموذج": performance, "حماية الملفات": files_page, "الإعدادات والتنبيهات": settings_page}
    if DEMO:
        pages.pop("حماية الملفات", None)
    if st.session_state.user != GUEST:
        pages["حسابي"] = account_page
    page = st.radio("الصفحات", list(pages))
    if st.button("▶ تشغيل محاكاة الهجمات", width="stretch", disabled=not can("simulate")):
        process = st.session_state.get("process")
        if process is None or process.poll() is not None:
            st.session_state.process = subprocess.Popen([sys.executable, str(BASE_DIR / "src" / "detect.py")])
    if st.button("بدء سجل جديد", width="stretch", key="newlog", disabled=not can("simulate")) and LOG.exists():
        LOG.rename(LOG.with_name(f"alerts_{datetime.now():%Y%m%d_%H%M%S}.csv"))
        st.session_state.seen = 0
    if st.button("تسجيل الخروج", width="stretch", key="logout"):
        del st.session_state["user"]
        st.rerun()

start_guard()
start_notifier()
if DEMO:
    start_demo_feed()
topbar()
components_script = """<script>if(!window.__tilt){window.__tilt=1;
const sel='[data-testid="stSidebar"] [data-testid="stRadio"] label';
document.addEventListener('mousemove',e=>{const l=e.target.closest&&e.target.closest(sel);if(!l)return;
const r=l.getBoundingClientRect(),x=(e.clientX-r.left)/r.width-.5,y=(e.clientY-r.top)/r.height-.5;
l.style.transform=`perspective(500px) translateY(-5px) rotateX(${-y*14}deg) rotateY(${x*14}deg)`;});
document.addEventListener('mouseout',e=>{const l=e.target.closest&&e.target.closest(sel);if(l)l.style.transform='';});}</script>"""
st.html(components_script, unsafe_allow_javascript=True)
st.html(f"<script>window.__vol={cfg['volume'] / 100};if(!window.__vt){{window.__vt=setInterval(()=>document.querySelectorAll('audio').forEach(a=>{{a.volume=window.__vol}}),200)}}</script>", unsafe_allow_javascript=True)
CLICK_JS = """const W=window.parent||window;W.__snd={on:__ON__,vol:__VOL__};
if(!W.__clk){W.__clk=1;let ctx;
W.document.addEventListener('pointerdown',function(e){
 if(!W.__snd.on)return;
 const t=e.target.closest&&e.target.closest('button, [role="tab"], [data-testid="stSidebar"] label');
 if(!t||t.disabled)return;
 ctx=ctx||new (W.AudioContext||W.webkitAudioContext)();
 if(ctx.state==='suspended')ctx.resume();
 const o=ctx.createOscillator(),g=ctx.createGain(),n=ctx.currentTime;
 o.type='triangle';o.frequency.setValueAtTime(1200,n);o.frequency.exponentialRampToValueAtTime(600,n+0.07);
 g.gain.setValueAtTime(0.35*W.__snd.vol,n);g.gain.exponentialRampToValueAtTime(0.001,n+0.09);
 o.connect(g);g.connect(ctx.destination);o.start(n);o.stop(n+0.1);},true);}"""
click_script = "<script>" + CLICK_JS.replace("__ON__", "true" if cfg["sound"] else "false").replace(
    "__VOL__", str(cfg["volume"] / 100)) + "</script>"
st.html(click_script, unsafe_allow_javascript=True)
try:
    import streamlit.components.v1 as components
    components.html(click_script, height=0)
except Exception:
    pass
pages[page]()
engine()
