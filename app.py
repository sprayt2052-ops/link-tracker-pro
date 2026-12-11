import csv
import io
import os
import re
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlparse

from flask import Flask, Response, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(APP_DIR, "visits.db"))
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "889900")
SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-secret-before-deploying")

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=16 * 1024,
)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS visits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                visited_at TEXT NOT NULL,
                browser TEXT NOT NULL,
                operating_system TEXT NOT NULL,
                device TEXT NOT NULL,
                referrer TEXT NOT NULL
            )
        """)

def describe_agent(ua):
    ua = (ua or "").lower()
    if "edg/" in ua:
        browser = "Microsoft Edge"
    elif "opr/" in ua or "opera" in ua:
        browser = "Opera"
    elif "chrome/" in ua and "chromium" not in ua:
        browser = "Chrome"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"
    else:
        browser = "Не определён"

    if "windows" in ua:
        os_name = "Windows"
    elif "android" in ua:
        os_name = "Android"
    elif "iphone" in ua or "ipad" in ua or "ios" in ua:
        os_name = "iOS"
    elif "mac os" in ua or "macintosh" in ua:
        os_name = "macOS"
    elif "linux" in ua:
        os_name = "Linux"
    else:
        os_name = "Не определена"

    if any(x in ua for x in ("ipad", "tablet")):
        device = "Планшет"
    elif any(x in ua for x in ("mobile", "iphone", "android")):
        device = "Телефон"
    else:
        device = "Компьютер"

    return browser, os_name, device

def safe_referrer(value):
    if not value:
        return "Прямой переход / неизвестно"
    try:
        host = urlparse(value).hostname or ""
        # Сохраняем только домен, не полный URL и возможные параметры.
        return host[:120] if re.fullmatch(r"[a-zA-Z0-9.-]+", host) else "Другой источник"
    except Exception:
        return "Другой источник"

def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapped

@app.get("/")
def index():
    return render_template("index.html")

@app.post("/consent")
def consent():
    choice = request.form.get("choice")
    if choice == "yes":
        browser, os_name, device = describe_agent(request.headers.get("User-Agent", ""))
        visited_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with db() as conn:
            conn.execute(
                "INSERT INTO visits (visited_at, browser, operating_system, device, referrer) VALUES (?, ?, ?, ?, ?)",
                (visited_at, browser, os_name, device, safe_referrer(request.referrer))
            )
        return render_template("thanks.html")
    return render_template("declined.html")

@app.route("/admin", methods=["GET", "POST"])
def admin_login():
    if session.get("admin"):
        return redirect(url_for("dashboard"))
    error = None
    if request.method == "POST":
        supplied = request.form.get("password", "")
        # Сравнение через Werkzeug; пароль задаётся переменной окружения.
        if check_password_hash(generate_password_hash(ADMIN_PASSWORD), supplied):
            session.clear()
            session["admin"] = True
            return redirect(url_for("dashboard"))
        error = "Неверный пароль."
    return render_template("login.html", error=error)

@app.get("/dashboard")
@admin_required
def dashboard():
    with db() as conn:
        visits = conn.execute("SELECT * FROM visits ORDER BY id DESC LIMIT 500").fetchall()
        total = conn.execute("SELECT COUNT(*) AS n FROM visits").fetchone()["n"]
    return render_template("dashboard.html", visits=visits, total=total)

@app.get("/export.csv")
@admin_required
def export_csv():
    with db() as conn:
        rows = conn.execute(
            "SELECT id, visited_at, browser, operating_system, device, referrer FROM visits ORDER BY id DESC"
        ).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Время (UTC)", "Браузер", "ОС", "Устройство", "Домен источника"])
    for row in rows:
        writer.writerow(list(row))
    return Response(
        "\ufeff" + output.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=visits.csv"}
    )

@app.post("/logout")
@admin_required
def logout():
    session.clear()
    return redirect(url_for("admin_login"))

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response

init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
