import base64
import hashlib
import hmac
import logging
import os
import re

from flask import Flask, jsonify, request, Response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import psycopg2
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

BASE = os.path.dirname(os.path.abspath(__file__))
PLANS = {"Базовый", "Стандарт", "Премиум"}
PHONE_RE = re.compile(r"^\+?[0-9 ()-]{7,20}$")
ADMIN_HASH = os.environ.get("ADMIN_TOKEN_SHA256", "")
if not re.fullmatch(r"[0-9a-f]{64}", ADMIN_HASH):
    raise SystemExit("ADMIN_TOKEN_SHA256 must be 64 hex chars")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("fitclub")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2048            # тело запроса <= 2 КБ
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)   # IP клиента от nginx

limiter = Limiter(get_remote_address, app=app, default_limits=["200 per 15 minutes"],
                  storage_uri="memory://")         # gunicorn запускается с 1 воркером

DSN = os.environ["DATABASE_URL"]                      # роль fit_public: SELECT на v_public_schedule, INSERT в leads
ADMIN_DSN = os.environ["ADMIN_DATABASE_URL"]          # роль fit_admin: только SELECT из leads

with open(os.path.join(BASE, "index.html"), encoding="utf-8") as f:
    PAGE = f.read()


def _hashes(tag):
    out = []
    for m in re.finditer(r"<%s>(.*?)</%s>" % (tag, tag), PAGE, re.S):
        d = base64.b64encode(hashlib.sha256(m.group(1).encode()).digest()).decode()
        out.append("'sha256-%s'" % d)
    return " ".join(out)


CSP = ("default-src 'none'; script-src %s https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js; "
       "style-src %s; style-src-attr 'unsafe-inline'; "
       "connect-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'" % (_hashes("script"), _hashes("style")))


@app.after_request
def secure_headers(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(self), microphone=()"
    resp.headers["Cache-Control"] = "no-store" if request.path.startswith("/api") else "public, max-age=300"
    resp.headers.pop("Server", None)
    return resp


def query(sql, params=None, fetch=False, dsn=None):
    """Только параметризованные запросы (psycopg2 экранирует значения)."""
    # Neon может «спать» (scale-to-zero), поэтому ждём подключение до 15 с
    conn = psycopg2.connect(dsn or DSN, connect_timeout=15, keepalives=1)
    try:
        with conn, conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall() if fetch else None
    finally:
        conn.close()


@app.get("/healthz")
@limiter.exempt
def healthz():
    return "ok"


@app.get("/")
def index():
    return Response(PAGE, mimetype="text/html")


@app.get("/api/classes")
def classes():
    rows = query("SELECT id, weekday, starts, title, trainer, places_left "
                 "FROM v_public_schedule ORDER BY session_date, starts", fetch=True)
    keys = ("id", "weekday", "starts", "title", "trainer", "capacity")
    return jsonify([dict(zip(keys, r)) for r in rows])


@app.post("/api/leads")
@limiter.limit("5 per hour")
def lead():
    b = request.get_json(silent=True)
    if not isinstance(b, dict):
        return jsonify(error="Некорректный запрос"), 400
    name = b.get("name"); phone = b.get("phone"); plan = b.get("plan")
    name = name.strip() if isinstance(name, str) else ""
    phone = phone.strip() if isinstance(phone, str) else ""
    if not 2 <= len(name) <= 60:
        return jsonify(error="Некорректное имя"), 400
    if not PHONE_RE.match(phone):
        return jsonify(error="Некорректный телефон"), 400
    if plan not in PLANS:
        return jsonify(error="Некорректный тариф"), 400
    ip_hash = hashlib.sha256(get_remote_address().encode()).hexdigest()[:16]
    query("INSERT INTO leads (name, phone, plan, ip_hash) VALUES (%s,%s,%s,%s)",
          (name, phone, plan, ip_hash))
    return jsonify(ok=True), 201


@app.get("/api/admin/leads")
@limiter.limit("10 per 15 minutes")
def admin_leads():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    given = hashlib.sha256(token.encode()).hexdigest()
    if not hmac.compare_digest(given, ADMIN_HASH):      # сравнение за постоянное время
        return jsonify(error="Unauthorized"), 401
    rows = query("SELECT id, name, phone, plan, created_at FROM leads ORDER BY id DESC LIMIT 200",
                 fetch=True, dsn=ADMIN_DSN)
    return jsonify([{"id": r[0], "name": r[1], "phone": r[2], "plan": r[3],
                     "created_at": r[4].isoformat()} for r in rows])


@app.errorhandler(Exception)
def on_error(e):
    # Детали ошибок (SQL, трейсы) наружу не отдаём — только в лог
    if isinstance(e, HTTPException):
        return jsonify(error=e.name), e.code
    log.error("internal error: %s", type(e).__name__)
    return jsonify(error="Ошибка сервера"), 500
