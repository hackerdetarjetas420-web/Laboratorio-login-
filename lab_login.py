import os
import secrets
import time

import uvicorn
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from starlette.middleware.sessions import SessionMiddleware

# Sin variable de entorno se genera una clave nueva en cada arranque
SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_urlsafe(32)
VALID_USERNAME = "crazyboss"
VALID_PASSWORD = "123456"  # débil a propósito: solo laboratorio
MAX_ATTEMPTS = 5
LOCK_SECONDS = 60

SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; form-action 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}

LOGIN_HTML = """<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Login</title></head>
<body>
<h1>Iniciar sesión</h1>
<form method="post" action="/login">
<input type="hidden" name="csrf_token" value="{csrf_token}">
<label>Usuario <input name="username" type="text" required></label>
<label>Contraseña <input name="password" type="password" required></label>
<button type="submit">Entrar</button>
</form>
</body>
</html>"""

PANEL_HTML = """<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><title>Panel</title></head>
<body>
<h1>Bienvenido al panel</h1>
<form method="post" action="/logout"><button type="submit">Cerrar sesión</button></form>
</body>
</html>"""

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

failed_attempts: dict[str, int] = {}
locked_until: dict[str, float] = {}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


def safe_equal(a: str, b: str) -> bool:
    return secrets.compare_digest(a.encode(), b.encode())


def is_locked(key: str) -> bool:
    until = locked_until.get(key)
    if until is None:
        return False
    if time.monotonic() < until:
        return True
    locked_until.pop(key, None)
    failed_attempts.pop(key, None)
    return False


def register_failure(key: str) -> None:
    failed_attempts[key] = failed_attempts.get(key, 0) + 1
    if failed_attempts[key] >= MAX_ATTEMPTS:
        locked_until[key] = time.monotonic() + LOCK_SECONDS


@app.get("/")
async def index():
    return RedirectResponse("/login", status_code=302)


@app.get("/login", response_class=HTMLResponse)
async def login_form(request: Request):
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
    session_token = request.session.get("csrf_token", "")
    if not session_token or not safe_equal(csrf_token, session_token):
        return PlainTextResponse("CSRF inválido", status_code=403)

    key = request.client.host  # bloqueo por IP
    if is_locked(key):
        return PlainTextResponse("Demasiados intentos", status_code=429)

    user_ok = safe_equal(username, VALID_USERNAME)
    password_ok = safe_equal(password, VALID_PASSWORD)
    if not (user_ok and password_ok):
        register_failure(key)
        return PlainTextResponse("Credenciales incorrectas", status_code=401)

    failed_attempts.pop(key, None)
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
    return HTMLResponse(PANEL_HTML)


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
