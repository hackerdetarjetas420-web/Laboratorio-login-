import hashlib
import html
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

import uvicorn
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.middleware.sessions import SessionMiddleware

# Sin variable de entorno se genera una clave nueva en cada arranque
SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_urlsafe(32)
LOCAL_TIME = timezone(timedelta(hours=-5))  # hora de Cancún

# Ruta de la base SQLite. DB_PATH debe apuntar al disco persistente montado
# en Render (p. ej. /var/data/lab.db); sin disco, se usa un archivo local
# que se pierde en cada redeploy.
DB_PATH = os.getenv("DB_PATH", "/var/data/lab.db")

# 100 cuentas ficticias de práctica con contraseñas débiles a propósito,
# igual que las "alumno1..9" originales del laboratorio. Sirven para
# generar volumen de intentos en el panel, nunca datos reales.
LAB_ACCOUNTS = [
    ('alumno1_estrella124', 'gato4606'),
    ('alumno2_rio238', 'qwerty'),
    ('alumno3_lago114', 'cometa9035'),
    ('alumno4_luna614', 'iloveyou'),
    ('alumno5_perro40', 'luna3682'),
    ('alumno6_rio527', 'monkey99'),
    ('alumno7_gato584', 'nube9028'),
    ('alumno8_zorro235', 'admin123'),
    ('alumno9_pino294', 'gato2715'),
    ('alumno10_volcan442', '111111'),
    ('alumno11_mango169', 'nube5614'),
    ('alumno12_sol104', 'iloveyou'),
    ('alumno13_sol377', 'oso9991'),
    ('alumno14_mango836', '123456'),
    ('alumno15_lago480', 'abeja2145'),
    ('alumno16_lobo90', 'welcome1'),
    ('alumno17_leon859', 'estrella6025'),
    ('alumno18_pino206', 'password'),
    ('alumno19_perro687', 'rio4841'),
    ('alumno20_luna885', 'abc123'),
    ('alumno21_sol399', 'mango7528'),
    ('alumno22_estrella864', '111111'),
    ('alumno23_playa389', 'oso3532'),
    ('alumno24_cometa283', 'password'),
    ('alumno25_roca660', 'playa8851'),
    ('alumno26_lago260', 'qwerty'),
    ('alumno27_aguila398', 'mango9225'),
    ('alumno28_rio711', '111111'),
    ('alumno29_mar804', 'perro3852'),
    ('alumno30_perro834', '111111'),
    ('alumno31_lobo284', 'luna3556'),
    ('alumno32_pino907', '111111'),
    ('alumno33_nube681', 'pez6582'),
    ('alumno34_estrella479', 'qwerty'),
    ('alumno35_mango152', 'rio9297'),
    ('alumno36_abeja279', 'monkey99'),
    ('alumno37_zorro929', 'pino6643'),
    ('alumno38_oso234', 'qwerty'),
    ('alumno39_rana515', 'luna871'),
    ('alumno40_sol166', 'qwerty'),
    ('alumno41_cometa442', 'roca1140'),
    ('alumno42_lobo400', 'monkey99'),
    ('alumno43_aguila551', 'mango9164'),
    ('alumno44_gato706', 'password'),
    ('alumno45_cometa916', 'abeja4471'),
    ('alumno46_mar666', '111111'),
    ('alumno47_sol310', 'zorro2691'),
    ('alumno48_aguila13', 'letmein'),
    ('alumno49_rana790', 'playa8417'),
    ('alumno50_sol901', 'letmein'),
    ('alumno51_estrella529', 'roca3358'),
    ('alumno52_taco392', 'qwerty'),
    ('alumno53_abeja986', 'mar8789'),
    ('alumno54_gato623', '111111'),
    ('alumno55_pez29', 'sol6047'),
    ('alumno56_leon255', '123456'),
    ('alumno57_rio909', 'pino1390'),
    ('alumno58_luna759', 'admin123'),
    ('alumno59_luna788', 'abeja2160'),
    ('alumno60_taco685', 'admin123'),
    ('alumno61_abeja179', 'mango8745'),
    ('alumno62_roca443', 'abc123'),
    ('alumno63_abeja783', 'lago3395'),
    ('alumno64_volcan329', 'iloveyou'),
    ('alumno65_cometa675', 'oso7277'),
    ('alumno66_rana472', 'password'),
    ('alumno67_rio240', 'luna5639'),
    ('alumno68_gato612', 'welcome1'),
    ('alumno69_rio612', 'rio217'),
    ('alumno70_luna734', '123456'),
    ('alumno71_rio79', 'perro5513'),
    ('alumno72_luna536', 'abc123'),
    ('alumno73_mango695', 'pez3610'),
    ('alumno74_abeja145', 'monkey99'),
    ('alumno75_pino494', 'rio7849'),
    ('alumno76_zorro204', 'password'),
    ('alumno77_sol684', 'zorro5904'),
    ('alumno78_zorro430', 'admin123'),
    ('alumno79_lago65', 'cometa1712'),
    ('alumno80_perro422', '111111'),
    ('alumno81_sol264', 'nube3216'),
    ('alumno82_abeja469', 'qwerty'),
    ('alumno83_zorro197', 'mango7679'),
    ('alumno84_rio905', 'password'),
    ('alumno85_aguila837', 'abeja1704'),
    ('alumno86_perro677', 'welcome1'),
    ('alumno87_gato105', 'mar3972'),
    ('alumno88_playa426', 'admin123'),
    ('alumno89_pez228', 'lobo1060'),
    ('alumno90_playa398', '123456'),
    ('alumno91_lobo281', 'aguila4773'),
    ('alumno92_zorro723', 'welcome1'),
    ('alumno93_cometa745', 'pez2636'),
    ('alumno94_nube313', 'abc123'),
    ('alumno95_perro603', 'lago8983'),
    ('alumno96_perro775', '111111'),
    ('alumno97_perro61', 'pino7911'),
    ('alumno98_rana951', 'welcome1'),
    ('alumno99_playa68', 'rana1412'),
    ('alumno100_playa80', 'monkey99'),
]


def hash_password(password: str) -> str:
    # sha256 con sal fija del proceso: suficiente para este laboratorio,
    # no para credenciales reales de producción.
    return hashlib.sha256((SECRET_KEY + password).encode()).hexdigest()


def get_db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS admin_users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS attempts_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            ip TEXT NOT NULL,
            username TEXT NOT NULL,
            result TEXT NOT NULL
        )"""
    )
    return conn


def ensure_admin_seeded() -> None:
    # Crea el usuario admin la primera vez que arranca, a partir de
    # ADMIN_USER / ADMIN_PASSWORD (o valores por defecto de prueba).
    admin_user = os.getenv("ADMIN_USER", "admin")
    admin_password = os.getenv("ADMIN_PASSWORD", "changeme123")
    with get_db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO admin_users (username, password_hash) VALUES (?, ?)",
            (admin_user, hash_password(admin_password)),
        )
        # INSERT OR IGNORE: si ya existen de un arranque anterior, no se tocan
        conn.executemany(
            "INSERT OR IGNORE INTO admin_users (username, password_hash) VALUES (?, ?)",
            [(u, hash_password(p)) for u, p in LAB_ACCOUNTS],
        )
        conn.commit()


def get_password_hash(username: str) -> str | None:
    with get_db() as conn:
        row = conn.execute(
            "SELECT password_hash FROM admin_users WHERE username = ?", (username,)
        ).fetchone()
        return row[0] if row else None


def log_attempt(ip: str, username: str, result: str) -> None:
    when = datetime.now(LOCAL_TIME).strftime("%d/%m %H:%M:%S")
    with get_db() as conn:
        conn.execute(
            "INSERT INTO attempts_log (ts, ip, username, result) VALUES (?, ?, ?, ?)",
            (when, ip, username, result),
        )
        conn.commit()


def recent_attempts(limit: int = 50) -> list[tuple[str, str, str, str]]:
    with get_db() as conn:
        rows = conn.execute(
            "SELECT ts, ip, username, result FROM attempts_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return rows

SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; form-action 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}

# Los estilos van en /style.css porque la CSP bloquea los estilos en línea
STYLE_CSS = """
:root { color-scheme: light dark; --bg:#eef1f8; --card:#fff; --text:#141a2a; --muted:#5d667a; --line:#d5dae6; --accent:#4f46e5; --error:#c62828; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0d1017; --card:#171b26; --text:#eef0f6; --muted:#9aa3b8; --line:#2d3446; --accent:#6d66f0; --error:#ff8a80; }
}
* { box-sizing: border-box; }
body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,sans-serif; }
main { width:100%; max-width:380px; padding:32px 24px; background:var(--card); border:1px solid var(--line); border-radius:20px; box-shadow:0 12px 32px rgba(0,0,0,.12); }
h1 { margin:0 0 8px; font-size:1.7rem; }
h2 { margin:24px 0 8px; font-size:1.1rem; }
p { margin:0 0 20px; color:var(--muted); line-height:1.45; font-size:.95rem; }
label { display:block; margin-bottom:16px; font-weight:600; font-size:.9rem; }
input { display:block; width:100%; margin-top:6px; padding:12px 14px; font-size:16px; color:var(--text); background:transparent; border:1px solid var(--line); border-radius:12px; }
input:focus { outline:2px solid var(--accent); border-color:transparent; }
button, .button { display:block; width:100%; margin-top:8px; padding:13px; font-size:1rem; font-weight:600; text-align:center; text-decoration:none; color:#fff; background:var(--accent); border:0; border-radius:12px; }
.error { color:var(--error); }
ul { list-style:none; margin:0 0 20px; padding:0; max-height:45vh; overflow-y:auto; }
li { padding:10px 0; border-bottom:1px solid var(--line); font-size:.9rem; overflow-wrap:anywhere; }
li span { display:block; color:var(--muted); font-size:.8rem; }
"""


def page(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title><link rel="stylesheet" href="/style.css"></head>
<body><main>{body}</main></body>
</html>"""


LOGIN_HTML = page("Login", """
<h1>Iniciar sesión</h1>
<p>Laboratorio de práctica: se registran la IP y el usuario de cada intento, y quien entre al panel puede verlos. No uses datos reales.</p>
<form method="post" action="/login">
<input type="hidden" name="csrf_token" value="{csrf_token}">
<label>Usuario <input name="username" type="text" autocapitalize="none" autocorrect="off" required></label>
<label>Contraseña <input name="password" type="password" required></label>
<button type="submit">Entrar</button>
</form>
""")

ERROR_HTML = page("Error", """
<h1 class="error">No se pudo entrar</h1>
<p>Credenciales incorrectas.</p>
<a class="button" href="/login">Volver a intentar</a>
""")

SQL_DUMP = """-- Datos ficticios de laboratorio
DROP TABLE IF EXISTS users;
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password VARCHAR(255) NOT NULL
);
INSERT INTO users VALUES
(1, 'user_bcrypt', '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW'),
(2, 'user_md5', 'e10adc3949ba59abbe56e057f20f883e'),
(3, 'user_sha1', '7c4a8d09ca3762af61e59520943dc26494f8941b'),
(4, 'user_sha256', '8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92'),
(5, 'user_plain', 'password123'),
(6, 'user_empty', '');
"""

app = FastAPI(title="Lab Login")
app.add_middleware(
    SessionMiddleware,  # HttpOnly siempre activo en este middleware
    secret_key=SECRET_KEY,
    session_cookie="session",
    same_site="lax",
    https_only=False,
)
ensure_admin_seeded()


def client_ip(request: Request) -> str:
    # En Render la IP del visitante llega en X-Forwarded-For (se puede falsificar)
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:45]
    return request.client.host


def log_event(event: str) -> None:
    print(f"[LAB] {event}", flush=True)


def panel_html() -> str:
    # html.escape evita que un usuario escrito en el login inyecte código
    rows = "".join(
        f"<li><strong>{html.escape(user)}</strong>: {result}"
        f"<span>{when} · IP {html.escape(ip)}</span></li>"
        for when, ip, user, result in recent_attempts()
    )
    return page("Panel", f"""
<h1>Bienvenido al panel</h1>
<h2>Últimos intentos</h2>
<ul>{rows or "<li>Sin intentos todavía</li>"}</ul>
<form method="post" action="/logout"><button type="submit">Cerrar sesión</button></form>
""")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


def safe_equal(a: str, b: str) -> bool:
    return secrets.compare_digest(a.encode(), b.encode())


@app.get("/")
async def index():
    return RedirectResponse("/login", status_code=302)


@app.get("/style.css")
async def style():
    return Response(content=STYLE_CSS, media_type="text/css")


@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
    log_event(f"visita ip={client_ip(request)!r}")
    token = request.session.get("csrf_token") or secrets.token_urlsafe(32)
    request.session["csrf_token"] = token
    return HTMLResponse(LOGIN_HTML.format(csrf_token=token))


@app.post("/login")
async def login(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    csrf_token: str = Form(""),
):
    ip = client_ip(request)
    session_token = request.session.get("csrf_token", "")
    if not session_token or not safe_equal(csrf_token, session_token):
        log_event(f"csrf_invalido ip={ip!r} usuario={username[:50]!r}")
        return PlainTextResponse("CSRF inválido", status_code=403)

    expected_hash = get_password_hash(username)
    password_ok = safe_equal(hash_password(password), expected_hash or "")
    result = "correcto" if expected_hash is not None and password_ok else "fallido"
    # La contraseña nunca se registra
    log_event(f"login_{result} ip={ip!r} usuario={username[:50]!r}")
    log_attempt(ip, username[:50], result)
    if result == "fallido":
        return HTMLResponse(ERROR_HTML, status_code=401)

    request.session.clear()
    request.session["authenticated"] = True
    return RedirectResponse("/panel", status_code=303)


@app.post("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/panel", response_class=HTMLResponse)
async def panel(request: Request):
    if not request.session.get("authenticated"):
        return RedirectResponse("/login", status_code=302)
    return HTMLResponse(panel_html())


@app.get("/sql_fake")
async def sql_fake():
    # Público a propósito: datos ficticios del ejercicio
    return Response(
        content=SQL_DUMP,
        media_type="application/sql",
        headers={"Content-Disposition": 'attachment; filename="users_dump.sql"'},
    )


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8001)
